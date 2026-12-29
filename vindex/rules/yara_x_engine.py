"""YARA-X rule engine: compiles .yar/.yara rules and scans binary/text columns.

This engine uses the `yara-x` Python bindings (Rust implementation) as an
alternative to the legacy `yara-python` engine. It is intentionally additive:
:class:`YaraXEngine` can be used alone, while
:class:`vindex.rules.yara_hybrid.HybridYaraEngine` runs YARA-X first and sends
the files it cannot compile to yara-python, so the full rule corpus keeps
working.
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import os
import tempfile
import threading
from importlib import metadata
from pathlib import Path
from typing import Any

from vindex.db.base import RowBatch  # noqa: F401  (re-exported for type hints)
from vindex.exceptions import RuleError
from vindex.models import ColumnInfo, RuleMatch
from vindex.rules.base import AbstractRuleEngine, CompiledRule
from vindex.rules.yara_engine import (  # noqa: F401  (detect_filetype re-exported)
    YARA_CONTEXT_LIMIT,
    detect_filetype,
    match_context_record,
)
from vindex.rules.yara_prune import drop_noise_rules, prune_fingerprint

# Result of a pruning pass, per source file: ``None`` means the file is used
# unchanged, otherwise it is the path of the pruned copy.
_PRUNED: dict[Path, Path | None] = {}

# External variables used by upstream rule sets (signature-base, YARA-Rules).
# Defined as compiler globals so the rules compile; real values are provided per
# scanned file at match time.
DEFAULT_EXTERNALS: dict[str, object] = {
    "filepath": "",
    "filename": "",
    "extension": "",
    "filetype": "",
    "owner": "",
}


def _yara_x_version() -> str:
    try:
        return metadata.version("yara-x")
    except metadata.PackageNotFoundError:  # pragma: no cover - binding always present
        return ""


def _import_yara_x() -> Any:
    try:
        import yara_x  # type: ignore
    except ImportError as exc:  # pragma: no cover - optional dependency
        raise RuleError(
            "yara-x is not installed. Reinstall vindex (`pip install .`) or "
            "install it with `pip install yara-x`."
        ) from exc
    return yara_x


def _pruned_source(path: Path, destination: Path = Path("/tmp")) -> str | None:
    """Return a pruned copy of ``path`` (or ``None`` when it is unchanged)."""

    if path in _PRUNED:
        cached = _PRUNED[path]
        return str(cached) if cached else None
    try:
        original = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        _PRUNED[path] = None
        return None
    stripped = drop_noise_rules(original)
    if stripped == original:
        _PRUNED[path] = None
        return None
    target = destination / f"pruned-{path.name}"
    target.write_text(stripped, encoding="utf-8")
    _PRUNED[path] = target
    return str(target)


class YaraXHit:
    """A YARA-X rule hit exposed with the yara-python match attributes.

    Downstream code (file scanner, DB scanner, tests) reads ``rule``, ``tags``,
    ``namespace`` and ``strings``; YARA-X exposes ``identifier``, ``patterns``
    and metadata instead, so this shim keeps a single consumer interface for
    both engines.

    Only plain Python values are kept: YARA-X objects are thread-affine and
    must not outlive the thread that produced them.
    """

    __slots__ = (
        "rule",
        "identifier",
        "tags",
        "namespace",
        "strings",
        "string_contexts",
    )

    def __init__(self, rule: Any, data: Any = None) -> None:
        self.rule = rule.identifier
        self.identifier = rule.identifier
        self.tags = [str(tag) for tag in rule.tags]
        self.namespace = str(rule.namespace)
        # yara-python exposes matched strings as objects with ``identifier``;
        # the consumers only read the identifier, so plain strings are enough.
        # YARA-X lists every pattern declared by a matching rule, so keep only
        # the ones that actually produced a match.
        self.strings = [
            pattern.identifier
            for pattern in rule.patterns
            if not hasattr(pattern, "matches") or pattern.matches
        ]
        self.string_contexts: list[dict[str, Any]] = []
        if data is None:
            return
        for pattern in getattr(rule, "patterns", None) or []:
            identifier = getattr(pattern, "identifier", "")
            matches = getattr(pattern, "matches", None)
            if not matches:
                continue
            try:
                iterator = iter(matches)
            except TypeError:
                continue
            for item in iterator:
                try:
                    offset = int(item.offset)
                    length = int(
                        getattr(item, "length", getattr(item, "matched_length", 0))
                        or 0
                    )
                except (AttributeError, TypeError, ValueError):
                    continue
                self.string_contexts.append(
                    match_context_record(data, identifier, offset, length)
                )
                if len(self.string_contexts) >= YARA_CONTEXT_LIMIT:
                    return


class YaraXCompiledRule(CompiledRule):
    """A compiled YARA-X rule set.

    A single instance may bundle many source files, each compiled in its own
    namespace (the original file path). ``source_for`` maps a match back to the
    file that declared it.
    """

    def __init__(
        self,
        rule_id: str,
        source_path: str,
        compiled: Any,
        source_map: dict[str, str] | None = None,
        serialized: bytes | None = None,
    ) -> None:
        self._rule_id = rule_id
        self._source_path = source_path
        self._compiled = compiled
        self._source_map = source_map or {}
        self._serialized = serialized

    @property
    def rule_id(self) -> str:
        return self._rule_id

    @property
    def rule_type(self) -> str:
        # Keep "YARA" so outputs, policies and tests stay engine-agnostic.
        return "YARA"

    @property
    def source_path(self) -> str:
        return self._source_path

    @property
    def serialized(self) -> bytes | None:
        return self._serialized

    def source_for(self, hit: Any) -> str:
        """Return the rule file that produced ``hit`` (namespace-aware)."""

        namespace = getattr(hit, "namespace", "") or ""
        return self._source_map.get(namespace, self._source_path)

    def rule_id_for(self, hit: Any) -> str:
        return f"yara:{self.source_for(hit)}"

    def match(
        self,
        data: bytes,
        externals: dict[str, object] | None = None,
        fast: bool = False,
        timeout: int = 0,
    ) -> list[YaraXHit]:
        """Run YARA-X matching on raw bytes.

        Mirrors :meth:`vindex.rules.yara_engine.YaraCompiledRule.match` so both
        engines can be used interchangeably by the file and database scanners.

        The scanner is created and destroyed inside this call: YARA-X scanners
        are bound to the thread that creates them and cannot be dropped from
        another thread, which is exactly what happens when a cached scanner is
        garbage-collected by the main thread.
        """

        yara_x = _import_yara_x()

        def _scan(payload: Any) -> list[YaraXHit]:
            scanner = yara_x.Scanner(self._compiled)
            if timeout > 0:
                # YARA-X interprets set_timeout(0) as "expire immediately".
                scanner.set_timeout(int(timeout))
            for key, value in (externals or {}).items():
                scanner.set_global(key, value)
            scanner.fast_scan(bool(fast))
            results = scanner.scan(payload)
            # Copy everything out before returning: Rule/Pattern objects are
            # thread-affine as well.
            return [YaraXHit(rule, data) for rule in results.matching_rules]

        try:
            try:
                return _scan(data)
            except TypeError:
                # Some YARA-X bindings only accept bytes/str: materialize a
                # buffer such as mmap.mmap and retry with identical rules.
                if isinstance(data, (bytes, bytearray, str)):
                    raise
                return _scan(bytes(data))
        except yara_x.TimeoutError as exc:
            raise RuleError(f"YARA-X scan timeout for {self._rule_id}: {exc}") from exc
        except RuleError:
            raise
        except Exception as exc:  # pragma: no cover - yara-x specific
            raise RuleError(f"YARA-X match failed for {self._rule_id}: {exc}") from exc


class YaraXEngine(AbstractRuleEngine):
    """Compiles YARA-X rules and scans BLOB/TEXT/BINARY columns.

    Uses YARA-X native serialization for the compiled-rule cache.
    """

    #: Short name shown in the rule-loading summary.
    label = "yara-x"

    _CACHE_LIMIT = 200_000

    def __init__(self, max_blob_size: int = 67_108_864, chunk_size: int = 1_048_576) -> None:
        self.max_blob_size = max_blob_size
        self.chunk_size = chunk_size
        self._match_cache: dict[str, dict[bytes, tuple[tuple[Any, ...], ...]]] = {}
        self._cache_lock = threading.Lock()

    # -- AbstractRuleEngine -------------------------------------------------

    def compile(
        self, rule_source: Any, source_label: str | None = None
    ) -> CompiledRule:
        """Compile a YARA source file into a :class:`YaraXCompiledRule`.

        ``source_label`` reports the original rule path when ``rule_source`` is
        a pruned copy written to a temporary directory.
        """

        yara_x = _import_yara_x()
        source_path = str(rule_source)
        self._match_cache.clear()
        try:
            compiler = self._new_compiler(yara_x)
            compiler.add_source(
                Path(source_path).read_text(encoding="utf-8", errors="ignore"),
                origin=source_path,
            )
            rules = compiler.build()
        except Exception as exc:
            raise RuleError(f"Failed to compile YARA-X rule {source_path}: {exc}") from exc

        label = source_label or source_path
        rule_id = f"yara:{label}"
        return YaraXCompiledRule(
            rule_id=rule_id,
            source_path=label,
            compiled=rules,
            serialized=self._serialize(rules),
        )

    def compile_many(
        self,
        rule_sources: list[Any],
        on_error: Any | None = None,
        cache_dir: str | Path | None = None,
    ) -> list[CompiledRule]:
        """Compile several YARA files into the smallest possible rule set.

        Bundling all files into one compiled object means each scanned file is
        evaluated in a single YARA-X pass instead of once per rule file, which
        is the dominant cost when thousands of rules are installed.

        Files that fail to compile are skipped individually, so a single broken
        rule file never disables the rest of the set. ``on_error`` is called as
        ``on_error(path, exception)`` for every file that had to be dropped.
        """

        yara_x = _import_yara_x()
        paths = [str(path) for path in rule_sources]
        if not paths:
            return []

        cache_bin: Path | None = None
        cache_meta: Path | None = None
        if cache_dir is not None:
            cache_bin, cache_meta = _yara_x_cache_paths(paths, cache_dir)
            cached = self._load_cache(yara_x, cache_bin, cache_meta, paths)
            if cached is not None:
                return [cached]

        with tempfile.TemporaryDirectory(prefix="vindex-yara-x-pruned-") as tmp:
            # ``compiled_source`` is what YARA-X parses (a pruned copy when
            # rules were stripped); the namespace keeps the original path so
            # reports and path-based policies still see the real rule location.
            compiled_source: dict[str, str] = {}
            for path in paths:
                compiled_source[path] = _pruned_source(Path(path), Path(tmp)) or path

            def _bundle(selected: list[str], cacheable: bool = False) -> CompiledRule | None:
                try:
                    compiler = self._new_compiler(yara_x)
                    for path in selected:
                        compiler.new_namespace(path)
                        compiler.add_source(
                            Path(compiled_source[path]).read_text(
                                encoding="utf-8", errors="ignore"
                            ),
                            origin=path,
                        )
                    rules = compiler.build()
                except Exception:
                    return None
                rule = YaraXCompiledRule(
                    rule_id="yara",
                    source_path=selected[0] if selected else "",
                    compiled=rules,
                    source_map={path: path for path in selected},
                    serialized=self._serialize(rules),
                )
                # Only a bundle covering the whole request may be cached under
                # this cache key: partial bundles (rules YARA-X rejected are
                # compiled by the fallback engine) would otherwise hide those
                # rules on the next run.
                if cacheable:
                    _save_cache(rule)
                return rule

            def _save_cache(rule: CompiledRule) -> None:
                if (
                    cache_bin is None
                    or cache_meta is None
                    or not isinstance(rule, YaraXCompiledRule)
                    or rule.serialized is None
                ):
                    return
                try:
                    cache_bin.parent.mkdir(parents=True, exist_ok=True)
                    cache_bin.write_bytes(rule.serialized)
                    cache_meta.write_text(
                        json.dumps(
                            {
                                "source_path": rule.source_path,
                                "source_map": rule._source_map,
                            }
                        ),
                        encoding="utf-8",
                    )
                except Exception:
                    pass

            bundled = _bundle(paths, cacheable=True)
            if bundled is not None:
                return [bundled]

            # At least one file is invalid: validate each one on its own, drop
            # the broken ones and retry the combined compile with the survivors.
            valid: list[str] = []
            for path in paths:
                try:
                    compiler = self._new_compiler(yara_x)
                    compiler.add_source(
                        Path(compiled_source[path]).read_text(
                            encoding="utf-8", errors="ignore"
                        ),
                        origin=path,
                    )
                    compiler.build()
                except Exception as exc:  # skip only the file that is really wrong
                    if on_error is not None:
                        on_error(path, exc)
                    continue
                valid.append(path)

            if not valid:
                return []

            bundled = _bundle(valid)
            if bundled is not None:
                return [bundled]

            # Extremely defensive fallback: keep per-file rules so every valid
            # file still runs.
            compiled_rules: list[CompiledRule] = []
            for path in valid:
                try:
                    compiled_rules.append(
                        self.compile(compiled_source[path], source_label=path)
                    )
                except Exception as exc:
                    if on_error is not None:
                        on_error(path, exc)
            return compiled_rules

    async def scan_batch(
        self,
        batch: RowBatch,
        compiled: CompiledRule,
        columns: list[str] | None = None,
    ) -> list[RuleMatch]:
        """Scan a row batch with a compiled YARA-X rule.

        YARA matching is pure CPU work, so it runs in a worker thread. Without
        that, database scans (one task per table) would execute it on the event
        loop and starve the file module that runs concurrently.
        """

        if not isinstance(compiled, YaraXCompiledRule):
            raise RuleError("YaraXEngine received a non-YARA-X compiled rule")

        return await asyncio.to_thread(self._scan_batch_sync, batch, compiled, columns)

    def _scan_batch_sync(
        self,
        batch: RowBatch,
        compiled: YaraXCompiledRule,
        columns: list[str] | None = None,
    ) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        yara_rule: YaraXCompiledRule = compiled
        with self._cache_lock:
            cache = self._match_cache.setdefault(yara_rule.rule_id, {})
        local_cache: dict[bytes, tuple[tuple[Any, ...], ...]] = {}

        for index, row in enumerate(batch.rows):
            items = (
                ((col, row.get(col)) for col in columns)
                if columns is not None
                else row.items()
            )
            for column, value in items:
                if value is None:
                    continue
                data = self._to_bytes(value)
                if data is None:
                    continue
                if len(data) > self.max_blob_size and self.max_blob_size > 0:
                    continue  # skip oversized blobs
                digest = hashlib.blake2b(data, digest_size=16).digest()
                hits = local_cache.get(digest)
                if hits is None:
                    with self._cache_lock:
                        hits = cache.get(digest)
                    if hits is None:
                        hits = self._match_content(yara_rule, data)
                        with self._cache_lock:
                            if len(cache) >= self._CACHE_LIMIT:
                                cache.pop(next(iter(cache)))
                            cache[digest] = hits
                    local_cache[digest] = hits
                if not hits:
                    continue
                for rule_id, rule_name, tags, source, namespace in hits:
                    tag_list = list(tags)
                    severity = next(
                        (
                            t.upper()
                            for t in tag_list
                            if t.upper() in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
                        ),
                        "MEDIUM",
                    )
                    matches.append(
                        RuleMatch(
                            rule_id=rule_id,
                            rule_type="YARA",
                            rule_name=rule_name,
                            severity=severity,
                            tags=tag_list,
                            meta={
                                "source": source,
                                "namespace": namespace,
                                "column": column,
                            },
                            matched_data={column: _truncate(value)},
                            row_pk=batch.pk_values[index] if batch.pk_values else row.get("id"),
                            row_index=index,
                            table=batch.table,
                        )
                    )
        return matches

    @staticmethod
    def _match_content(
        yara_rule: YaraXCompiledRule, data: bytes
    ) -> tuple[tuple[Any, ...], ...]:
        """Return the cacheable description of the hits for ``data``."""

        try:
            yara_matches = yara_rule.match(
                data,
                externals={
                    "filepath": "",
                    "filename": "",
                    "extension": "",
                    "filetype": detect_filetype(data),
                    "owner": "",
                },
            )
        except RuleError:
            return ()
        return tuple(
            (
                yara_rule.rule_id_for(ym),
                getattr(ym, "rule", "unknown"),
                tuple(getattr(ym, "tags", []) or []),
                yara_rule.source_for(ym),
                getattr(ym, "namespace", ""),
            )
            for ym in yara_matches
        )

    def get_applicable_columns(self, columns: list[ColumnInfo]) -> list[str]:
        """YARA applies to BINARY, TEXT, and JSON columns."""

        applicable = {"BINARY", "TEXT", "JSON"}
        return [c.name for c in columns if c.generic_type in applicable]

    # -- helpers ------------------------------------------------------------

    @staticmethod
    def _new_compiler(yara_x: Any) -> Any:
        # relaxed_re_syntax keeps compatibility with legacy YARA rule sets that
        # use escape sequences YARA-X rejects by default (e.g. ``\R``).
        compiler = yara_x.Compiler(relaxed_re_syntax=True, error_on_slow_pattern=False)
        # Globals used by upstream rule sets must exist before add_source, and
        # scanners can only set variables that were defined here.
        for key, value in DEFAULT_EXTERNALS.items():
            compiler.define_global(key, value)
        return compiler

    @staticmethod
    def _serialize(rules: Any) -> bytes | None:
        try:
            buffer = io.BytesIO()
            rules.serialize_into(buffer)
            return buffer.getvalue()
        except Exception:  # pragma: no cover - serialization is best-effort
            return None

    @staticmethod
    def _load_cache(
        yara_x: Any, cache_bin: Path, cache_meta: Path, paths: list[str]
    ) -> YaraXCompiledRule | None:
        if not cache_bin.exists() or not cache_meta.exists():
            return None
        try:
            meta = json.loads(cache_meta.read_text(encoding="utf-8"))
            source_map = dict(meta.get("source_map") or {})
            # Reject incomplete bundles: a cache entry written from a subset of
            # the requested files must not hide the missing rules.
            if paths and not set(paths).issubset(source_map):
                return None
            with cache_bin.open("rb") as fh:
                rules = yara_x.Rules.deserialize_from(fh)
            data = cache_bin.read_bytes()
        except Exception:
            return None
        return YaraXCompiledRule(
            rule_id="yara",
            source_path=str(meta.get("source_path") or (paths[0] if paths else "")),
            compiled=rules,
            source_map=source_map,
            serialized=data,
        )

    @staticmethod
    def _to_bytes(value: Any) -> bytes | None:
        if isinstance(value, bytes):
            return value
        if isinstance(value, str):
            return value.encode("utf-8", errors="ignore")
        if isinstance(value, bytearray):
            return bytes(value)
        return None

    @staticmethod
    def _chunked(data: bytes, size: int) -> list[bytes]:
        return [data[i : i + size] for i in range(0, len(data), size)]


def _yara_x_cache_paths(paths: list[str], cache_dir: str | Path) -> tuple[Path, Path]:
    hasher = hashlib.sha256()
    hasher.update(_yara_x_version().encode())
    hasher.update(b":" + prune_fingerprint().encode("ascii"))
    for path in sorted(paths):
        hasher.update(path.encode("utf-8", errors="ignore"))
        try:
            st = os.stat(path)
            hasher.update(f":{st.st_mtime_ns}:{st.st_size}\n".encode())
        except OSError:
            hasher.update(b":missing\n")
    key = hasher.hexdigest()[:24]
    base = Path(cache_dir).expanduser() / f"yara_x_bundle_{key}"
    return base.with_suffix(".yarax"), base.with_suffix(".json")


def _truncate(value: Any, max_len: int = 200) -> Any:
    if isinstance(value, str) and len(value) > max_len:
        return value[:max_len] + "..."
    if isinstance(value, bytes) and len(value) > max_len:
        return value[:max_len] + b"..."
    return value