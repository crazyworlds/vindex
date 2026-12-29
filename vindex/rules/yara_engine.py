"""YARA rule engine: compiles .yar/.yara rules and scans binary/text columns."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import tempfile
import threading
import warnings
from pathlib import Path
from typing import Any

from vindex.db.base import RowBatch  # noqa: F401  (re-exported for type hints)
from vindex.exceptions import RuleError
from vindex.models import ColumnInfo, RuleMatch
from vindex.rules.base import AbstractRuleEngine, CompiledRule
from vindex.rules.yara_prune import drop_noise_rules, prune_fingerprint

# Result of a pruning pass, per source file: ``None`` means the file is used
# unchanged, otherwise it is the path of the pruned copy.
_PRUNED: dict[Path, Path | None] = {}

# yara-python emits a RuntimeWarning ("too many matches for string ...") when a
# string exceeds its internal match limit on a large input. It does not change
# the scan result, so suppress it to keep the scan output readable.
warnings.filterwarnings("ignore", message="too many matches", category=RuntimeWarning)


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

# External variables used by upstream rule sets (signature-base, YARA-Rules).
# Supplying defaults lets those rules compile; real values are provided per
# scanned file at match time.
DEFAULT_EXTERNALS: dict[str, object] = {
    "filepath": "",
    "filename": "",
    "extension": "",
    "filetype": "",
    "owner": "",
}

# Snippet shown around each matched YARA string, THOR-style, so false positives
# such as `$b` in minified JS or `$` in a security scanner can be judged without
# opening the file.
YARA_CONTEXT_WINDOW = 40
YARA_CONTEXT_LIMIT = 12
_YARA_MATCH_PREVIEW = 160


def _display_bytes(raw: bytes) -> str:
    text = raw.decode("utf-8", errors="replace")
    return "".join(
        ch
        if ch in "\n\t" or (ord(ch) >= 32 and ord(ch) != 127)
        else "."
        for ch in text
    )


def match_context_record(
    data: bytes, identifier: object, offset: int, length: int
) -> dict[str, Any]:
    """Build one human-readable context snippet around a YARA string match."""

    offset = max(0, int(offset))
    length = max(0, int(length))
    preview_len = min(length, _YARA_MATCH_PREVIEW)
    start = max(0, offset - YARA_CONTEXT_WINDOW)
    end = min(
        len(data), offset + preview_len + YARA_CONTEXT_WINDOW
    )
    return {
        "id": str(identifier),
        "offset": offset,
        "length": length,
        "match": _display_bytes(bytes(data[offset : offset + preview_len])),
        "context": _display_bytes(bytes(data[start:end])),
    }


def yara_hit_contexts(hit: Any, data: bytes) -> list[dict[str, Any]]:
    """Extract context snippets from a yara-python/YARA-X hit."""

    provided = getattr(hit, "string_contexts", None)
    if provided:
        return list(provided)[:YARA_CONTEXT_LIMIT]
    contexts: list[dict[str, Any]] = []
    for item in getattr(hit, "strings", None) or []:
        identifier = getattr(item, "identifier", item)
        instances = getattr(item, "instances", None) or []
        for instance in instances:
            try:
                offset = int(instance.offset)
                length = getattr(
                    instance, "matched_length", getattr(instance, "length", 0)
                )
                length = int(length or 0)
            except (AttributeError, TypeError, ValueError):
                continue
            contexts.append(match_context_record(data, identifier, offset, length))
            if len(contexts) >= YARA_CONTEXT_LIMIT:
                return contexts
    return contexts


def detect_filetype(data: bytes) -> str:
    """Best-effort file type name used by THOR/signature-base style rules.

    Accepts bytes-like objects as well (e.g. ``mmap.mmap``): only the leading
    magic bytes are inspected, so slicing first is cheap.
    """

    if not isinstance(data, (bytes, bytearray)):
        try:
            data = bytes(data[:16])
        except Exception:
            return ""
    if data.startswith(b"\x7fELF"):
        return "ELF"
    if data.startswith(b"MZ"):
        return "EXE"
    if data.startswith(b"%PDF"):
        return "PDF"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "GIF"
    if data.startswith(b"\x89PNG"):
        return "PNG"
    if data.startswith(b"\xff\xd8"):
        return "JPG"
    if data.startswith(b"PK\x03\x04"):
        return "ZIP"
    if data.startswith(b"{\\rtf"):
        return "RTF"
    return ""


class YaraCompiledRule(CompiledRule):
    """A compiled YARA rule set.

    A single instance may bundle many source files, each compiled in its own
    namespace. ``source_for`` maps a match back to the file that declared it.
    """

    def __init__(
        self,
        rule_id: str,
        source_path: str,
        compiled: Any,
        source_map: dict[str, str] | None = None,
    ) -> None:
        self._rule_id = rule_id
        self._source_path = source_path
        self._compiled = compiled
        self._source_map = source_map or {}

    @property
    def rule_id(self) -> str:
        return self._rule_id

    @property
    def rule_type(self) -> str:
        return "YARA"

    @property
    def source_path(self) -> str:
        return self._source_path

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
    ) -> list[Any]:
        """Run YARA matching on raw bytes. Returns raw YARA match objects."""

        kwargs: dict[str, Any] = {}
        if externals:
            kwargs["externals"] = externals
        if fast:
            kwargs["fast"] = True
        if timeout:
            kwargs["timeout"] = timeout
        try:
            try:
                return self._compiled.match(data=data, **kwargs)  # type: ignore[attr-defined]
            except TypeError:
                # Older yara-python builds reject buffer objects such as
                # mmap.mmap: materialize bytes and retry without changing
                # which rules run.
                if isinstance(data, (bytes, bytearray)):
                    raise
                return self._compiled.match(data=bytes(data), **kwargs)  # type: ignore[attr-defined]
        except Exception as exc:  # pragma: no cover - yara-specific
            raise RuleError(f"YARA match failed for {self._rule_id}: {exc}") from exc


class YaraEngine(AbstractRuleEngine):
    """Compiles YARA rules and scans BLOB/TEXT/BINARY columns."""

    # Database tables repeat the same values in many rows (CMS metadata,
    # timestamps, flags). Identical bytes always produce identical YARA hits,
    # so results are cached per compiled set and per content digest.
    _CACHE_LIMIT = 200_000

    def __init__(self, max_blob_size: int = 67_108_864, chunk_size: int = 1_048_576) -> None:
        self.max_blob_size = max_blob_size
        self.chunk_size = chunk_size
        self._match_cache: dict[int, dict[bytes, tuple[tuple[Any, ...], ...]]] = {}
        self._cache_lock = threading.Lock()

    # -- AbstractRuleEngine -------------------------------------------------

    def compile(
        self, rule_source: Any, source_label: str | None = None
    ) -> CompiledRule:
        """Compile a YARA source file into a :class:`YaraCompiledRule`.

        ``source_label`` reports the original rule path when ``rule_source`` is
        a pruned copy written to a temporary directory.
        """

        try:
            import yara  # type: ignore
        except ImportError as exc:  # pragma: no cover - optional dependency
            raise RuleError(
                "yara-python is not installed. Install it with `pip install yara-python`."
            ) from exc

        source_path = str(rule_source)
        self._match_cache.clear()
        try:
            compiled = yara.compile(filepath=source_path, externals=DEFAULT_EXTERNALS)
        except Exception as exc:  # pragma: no cover - yara-specific
            raise RuleError(f"Failed to compile YARA rule {source_path}: {exc}") from exc

        label = source_label or source_path
        rule_id = f"yara:{label}"
        return YaraCompiledRule(rule_id=rule_id, source_path=label, compiled=compiled)

    def compile_many(
        self,
        rule_sources: list[Any],
        on_error: Any | None = None,
        cache_dir: str | Path | None = None,
    ) -> list[CompiledRule]:
        """Compile several YARA files into the smallest possible rule set.

        Bundling all files into one compiled object means each scanned file is
        evaluated in a single YARA pass instead of once per rule file, which is
        the dominant cost when thousands of rules are installed.

        Files that fail to compile are skipped individually, so a single broken
        rule file never disables the rest of the set. ``on_error`` is called as
        ``on_error(path, exception)`` for every file that had to be dropped.
        """

        try:
            import yara  # type: ignore
        except ImportError as exc:  # pragma: no cover - optional dependency
            raise RuleError(
                "yara-python is not installed. Install it with `pip install yara-python`."
            ) from exc

        paths = [str(path) for path in rule_sources]
        if not paths:
            return []

        cache_yarac: Path | None = None
        cache_meta: Path | None = None
        if cache_dir is not None:
            cache_yarac, cache_meta = _yara_cache_paths(paths, cache_dir, yara)
            if cache_yarac.exists() and cache_meta.exists():
                try:
                    meta = json.loads(cache_meta.read_text(encoding="utf-8"))
                    compiled = yara.load(str(cache_yarac))
                    return [
                        YaraCompiledRule(
                            rule_id="yara",
                            source_path=str(meta.get("source_path") or paths[0]),
                            compiled=compiled,
                            source_map=dict(meta.get("source_map") or {}),
                        )
                    ]
                except Exception:
                    pass

        with tempfile.TemporaryDirectory(prefix="vindex-yara-pruned-") as tmp:
            # ``compiled_source`` is what YARA parses (a pruned copy when rules
            # were stripped); ``source_map`` keeps the original path so reports
            # and path-based policies (e.g. executable-only families) still see
            # the real rule location.
            compiled_source: dict[str, str] = {}
            for path in paths:
                compiled_source[path] = _pruned_source(Path(path), Path(tmp)) or path

            def _bundle(selected: list[str]) -> CompiledRule | None:
                try:
                    compiled = yara.compile(
                        filepaths={path: compiled_source[path] for path in selected},
                        externals=DEFAULT_EXTERNALS,
                    )
                except Exception:
                    return None
                return YaraCompiledRule(
                    rule_id="yara",
                    source_path=selected[0] if selected else "",
                    compiled=compiled,
                    source_map={path: path for path in selected},
                )

            def _save_cache(rule: CompiledRule) -> None:
                if (
                    cache_yarac is None
                    or cache_meta is None
                    or not isinstance(rule, YaraCompiledRule)
                ):
                    return
                try:
                    cache_yarac.parent.mkdir(parents=True, exist_ok=True)
                    rule._compiled.save(str(cache_yarac))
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

            bundled = _bundle(paths)
            if bundled is not None:
                _save_cache(bundled)
                return [bundled]

            # At least one file is invalid: validate each one on its own, drop
            # the broken ones and retry the combined compile with the survivors.
            valid: list[str] = []
            for path in paths:
                try:
                    yara.compile(
                        filepath=compiled_source[path], externals=DEFAULT_EXTERNALS
                    )
                except Exception as exc:  # skip only the file that is really wrong
                    if on_error is not None:
                        on_error(path, exc)
                    continue
                valid.append(path)

            if not valid:
                return []

            bundled = _bundle(valid)
            if bundled is not None:
                _save_cache(bundled)
                return [bundled]

            # Extremely defensive fallback (e.g. cross-file conflicts despite
            # namespaces): keep per-file rules so every valid file still runs.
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
        """Scan a row batch with a compiled YARA rule.

        YARA matching is pure CPU work, so it runs in a worker thread. Without
        that, database scans (one task per table) would execute it on the event
        loop and starve the file module that runs concurrently.
        """

        if not isinstance(compiled, YaraCompiledRule):
            raise RuleError("YaraEngine received a non-YARA compiled rule")

        return await asyncio.to_thread(self._scan_batch_sync, batch, compiled, columns)

    def _scan_batch_sync(
        self,
        batch: RowBatch,
        compiled: YaraCompiledRule,
        columns: list[str] | None = None,
    ) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        yara_rule: YaraCompiledRule = compiled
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
        yara_rule: YaraCompiledRule, data: bytes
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


def _yara_cache_paths(
    paths: list[str], cache_dir: str | Path, yara_module: Any
) -> tuple[Path, Path]:
    hasher = hashlib.sha256()
    hasher.update(str(getattr(yara_module, "__version__", "")).encode())
    hasher.update(b":" + prune_fingerprint().encode("ascii"))
    for path in sorted(paths):
        hasher.update(path.encode("utf-8", errors="ignore"))
        try:
            st = os.stat(path)
            hasher.update(f":{st.st_mtime_ns}:{st.st_size}\n".encode())
        except OSError:
            hasher.update(b":missing\n")
    key = hasher.hexdigest()[:24]
    base = Path(cache_dir).expanduser() / f"yara_bundle_{key}"
    return base.with_suffix(".yarac"), base.with_suffix(".json")


def _truncate(value: Any, max_len: int = 200) -> Any:
    if isinstance(value, str) and len(value) > max_len:
        return value[:max_len] + "..."
    if isinstance(value, bytes) and len(value) > max_len:
        return value[:max_len] + b"..."
    return value
