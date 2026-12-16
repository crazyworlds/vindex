"""Core scanner: orchestrates DB introspection, rule engines, IOC matching, and output."""

from __future__ import annotations

import asyncio
import inspect
import re
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from vindex.checkpoint.manager import CheckpointManager
from vindex.config import OutputHandlerConfig, VindexSettings, load_config
from vindex.db.base import AbstractConnection, AbstractDatabase
from vindex.db.factory import create_database
from vindex.exceptions import DatabaseError, VindexError
from vindex.ioc.loader import load_configured
from vindex.ioc.matcher import IOCMatcher
from vindex.log import log, reset_clock
from vindex.models import RuleMatch, ScanResult, TableSpec
from vindex.output.base import AbstractOutputHandler
from vindex.output.console import ConsoleHandler
from vindex.output.csv import CSVHandler
from vindex.output.html import HTMLHandler
from vindex.output.jsonl import JSONLHandler
from vindex.output.sarif import SARIFHandler
from vindex.output.table import TableHandler
from vindex.progress import ScanProgress
from vindex.rules import create_yara_engine
from vindex.rules.compiler_cache import RuleCache
from vindex.rules.dsl_engine import DslEngine
from vindex.rules.python_engine import PythonEngine
from vindex.rules.registry import RuleRegistry, discover_rule_files
from vindex.rules.sigma_engine import SigmaEngine
from vindex.scenarios import ScenarioEngine, ScenarioLoader
from vindex.utils.mapping import SigmaFieldMapper


def _expand_timestamp(value: str | None, timestamp: str | None = None) -> str | None:
    """Replace the ``${TIMESTAMP}`` placeholder in output paths with a real
    timestamp so reports get a unique, meaningful file name."""
    if value is None:
        return None
    if timestamp is None:
        timestamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
    return value.replace("${TIMESTAMP}", timestamp)


def _ai_output_path(path: str, suffix: str = ".ai") -> str:
    """Insert ``suffix`` before the file extension: ``report.jsonl`` -> ``report.ai.jsonl``."""

    candidate = Path(path)
    return str(candidate.with_name(f"{candidate.stem}{suffix}{candidate.suffix}"))


# Real SQL syntax (not just a word) that makes an anomalous-query match
# plausible. Used to tell an injected query from application prose/translation
# strings where the Sigma keyword list fires on bare words like "drop"/"select".
_SQL_CONTEXT_RE = re.compile(
    r"(?is)\b(?:"
    r"drop\s+(?:table|database|schema|view|index)"
    r"|truncate\s+table"
    r"|dump\s+(?:table|database)"
    r"|union\s+(?:all\s+)?select"
    r"|select\s+\*"
    r"|select\s+.+?\s+from\s+"
    r"|insert\s+into"
    r"|delete\s+from"
    r"|update\s+\w+\s+set"
    r")"
)


# Bare Sigma keywords of ``db_anomalous_query``. When one of these appears as
# a substring (the rule's own matching semantics) without real SQL syntax, it
# is CMS prose such as a translation key ``JCE_LINK_DROP``.
_BARE_SQL_KEYWORD_RE = re.compile(r"(?i)(?:drop|truncate|dump|select)")


def _is_sigma_sql_keyword_fp(
    match: RuleMatch, rows: list[dict[str, Any]]
) -> bool:
    """Return True when a Sigma SQL-keyword match is benign application text.

    External Sigma rules like ``db_anomalous_query`` ("Suspicious SQL Query")
    match bare words (``drop``, ``select``, ...) anywhere in a row. Stored
    application text -- translation strings, HTML/JSON/PHP content, config
    values -- is full of such words in any tool or framework, CMS or custom.
    The rule file is downloaded externally and can change at any time, so the
    FP recognition lives here in vindex code, never in the rule YAML.

    A match is suppressed when it comes from a SIGMA_MEMORY rule whose name
    hints at SQL queries, and the matched row has no real SQL syntax (no
    ``DROP TABLE``, ``TRUNCATE TABLE``, ``SELECT ... FROM``, ...) but does
    carry a bare keyword or HTML/JSON content. A real-looking query is kept on
    any table.
    """
    if match.rule_type != "SIGMA_MEMORY":
        return False

    name = (match.rule_name or "").lower()
    rule_id = (match.rule_id or "").lower()
    if not (
        "sql" in name
        or "anomalous" in name
        or "db_anomalous" in rule_id
        or "suspicious_sql" in rule_id
    ):
        return False

    table = (match.table or "").lower()
    if "/" in table or table.endswith(".log"):
        # Log-file tables (file paths) are not database tables.
        return False

    idx = match.row_index
    if idx is None or idx >= len(rows):
        return False
    row = rows[idx]

    values = [str(value) for value in row.values() if value is not None]

    # A genuine query carries real SQL syntax: never suppress it.
    if any(_SQL_CONTEXT_RE.search(text) for text in values):
        return False

    # No SQL syntax: HTML/JSON content or a bare keyword (drop/truncate/dump/
    # select) in application prose is what the external keyword rule
    # false-positives on.
    for text in values:
        if re.search(r"<[a-zA-Z][^>]*>", text):
            return True
        if re.search(r'\{\s*"[^"]+"\s*:', text):
            return True
        if _BARE_SQL_KEYWORD_RE.search(text):
            return True

    return False

# Per-value and per-row caps for the full-row "result" attached to each match.
# Large TEXT/JSON blobs are truncated so a finding stays readable and the report
# file stays a sensible size; the locator still lets a reviewer pull the full row.
_ROW_VALUE_LIMIT = 4096
_ROW_MAX_COLUMNS = 256


def _sql_logsource_applies(logsource: dict[str, object]) -> bool:
    """Whether a Sigma rule's logsource can apply to a SQL database table."""

    if not logsource:
        return True
    category = str(logsource.get("category") or "").lower()
    product = str(logsource.get("product") or "").lower()
    service = str(logsource.get("service") or "").lower()
    return (
        category in ("database", "sql", "application", "webserver", "proxy")
        or product
        in (
            "sql",
            "mysql",
            "postgresql",
            "sqlite",
            "mariadb",
            "mssql",
            "oracle",
            "web",
            "apache",
            "nginx",
            "httpd",
            "php",
        )
        or service
        in (
            "sql",
            "mysql",
            "postgresql",
            "sqlite",
            "database",
            "access-log",
            "access_log",
        )
    )


def _truncate_row(row: dict[str, Any]) -> dict[str, Any]:
    """Return a bounded copy of a source row for evidence display."""

    out: dict[str, Any] = {}
    for column, value in list(row.items())[:_ROW_MAX_COLUMNS]:
        if isinstance(value, (bytes, bytearray)):
            out[column] = f"<{len(value)} bytes>"
        elif isinstance(value, str) and len(value) > _ROW_VALUE_LIMIT:
            out[column] = value[:_ROW_VALUE_LIMIT] + f"… (+{len(value) - _ROW_VALUE_LIMIT} chars)"
        else:
            out[column] = value
    return out


class Scanner:
    """Main scan orchestration across database, rules, IOCs, and outputs."""

    def __init__(
        self,
        settings: VindexSettings | None = None,
        use_cache: bool = True,
        verbose: bool = False,
    ) -> None:
        self.settings = settings or load_config()
        self.verbose = verbose
        self.database: AbstractDatabase | None = None
        self.connection: AbstractConnection | None = None
        self._connections: list[AbstractConnection] = []
        self.registry: RuleRegistry | None = None
        self.ioc_matcher: IOCMatcher | None = None
        self.checkpoint: CheckpointManager | None = None
        self.output_handlers: list[AbstractOutputHandler] = []
        self.output_files: list[tuple[str, str]] = []
        self._pseudonymizer: Any = None
        self.progress = ScanProgress(enabled=False)
        # Modules run concurrently; handlers are shared, so writes are
        # serialized to keep JSONL lines and HTML/console output intact.
        self._output_lock = asyncio.Lock()
        self.sigma_mapper: SigmaFieldMapper | None = None
        self.yara_engine = create_yara_engine(self.settings)
        self.sigma_engine = SigmaEngine(mode=self.settings.rules.sigma_mode)
        self.log_sigma_engine = SigmaEngine(mode="memory")
        self.log_sigma_rules: list[Any] = []
        self.dsl_engine = DslEngine()
        self.python_engine = PythonEngine()
        self._cache = RuleCache(self.settings.rules.cache_dir)
        self._use_cache = use_cache

    # -- lifecycle ---------------------------------------------------------

    async def connect(self) -> None:
        """Connect to the configured database."""

        db_config = self.settings.database
        if not db_config.uri and not db_config.type:
            raise DatabaseError("No database.uri or database.type configured")
        self.database = create_database(db_config.uri, db_config)
        self.connection = await self.database.connect(db_config.uri, db_config)
        self._connections = [self.connection]

    async def _new_connection(self) -> AbstractConnection:
        """Open an additional connection (drivers are not concurrency-safe)."""

        if self.database is None:
            raise DatabaseError("Not connected to a database")
        db_config = self.settings.database
        connection = await self.database.connect(db_config.uri, db_config)
        self._connections.append(connection)
        return connection

    async def close(self) -> None:
        """Close every connection opened by the scanner."""

        for connection in reversed(self._connections):
            try:
                await connection.close()
            except Exception:  # pragma: no cover - best effort on teardown
                pass
        self._connections = []
        self.connection = None
        if self.database is not None:
            terminate = getattr(self.database, "terminate", None)
            if terminate is not None:
                try:
                    await terminate()
                except Exception:  # pragma: no cover - best effort on teardown
                    pass
        if self.checkpoint is not None:
            try:
                self.checkpoint.store.close()
            except Exception:  # pragma: no cover - best effort on teardown
                pass

    # -- setup -------------------------------------------------------------

    def _modules(self) -> list[str]:
        modules = [module.lower() for module in self.settings.scan.modules]
        unknown = set(modules) - {"sql", "files", "logs"}
        if unknown:
            raise VindexError(
                f"Unknown scan module(s): {', '.join(sorted(unknown))}. "
                "Use sql, files, logs."
            )
        if not modules:
            raise VindexError("scan.modules is empty; enable at least one of sql, files, logs")
        return modules

    def _rule_config_hash(self) -> str:
        cfg = {
            "modules": self.settings.scan.modules,
            "yara_dirs": self.settings.rules.yara_dirs,
            "yara_db_dirs": self.settings.rules.effective_yara_db_dirs,
            "sigma_dirs": self.settings.rules.sigma_dirs,
            "logs_sigma_dirs": self.settings.logs.sigma_dirs,
            "sigma_mode": self.settings.rules.sigma_mode,
            "dsl_dirs": self.settings.rules.dsl_dirs,
            "python_dirs": self.settings.rules.python_dirs,
            "sigma_mapping": self.settings.sigma_mapping.model_dump(),
        }
        return self._cache.config_hash(cfg)

    def _skip_rule(self, path: Any, exc: Exception) -> None:
        """Report a rule that failed to compile.

        Individual skips are noisy with the full external ruleset (dozens of
        unsupported Sigma/YARA constructs), so they are only shown with
        ``--verbose``. The per-engine summary line still reports the count.
        """
        if self.verbose:
            log(f"skipping rule {path}: {exc}")

    async def load_rules(self) -> None:
        """Load and compile the rule sets required by the enabled modules."""

        self.registry = RuleRegistry()
        config_hash = self._rule_config_hash()
        modules = set(self._modules())

        self.sigma_mapper = SigmaFieldMapper(
            overrides=self.settings.sigma_mapping.overrides,
            auto_discover=self.settings.sigma_mapping.auto_discover,
        )
        self.sigma_engine = SigmaEngine(
            mode=self.settings.rules.sigma_mode, mapper=self.sigma_mapper
        )

        loaders: list[tuple[str, list[str], tuple[str, ...], Any]] = []
        if "files" in modules:
            loaders.append(
                ("YARA", self.settings.rules.yara_dirs, (".yar", ".yara"), self.yara_engine)
            )
        yara_db_dirs = self.settings.rules.effective_yara_db_dirs
        if "sql" in modules and yara_db_dirs:
            loaders.append(
                (
                    "YARA_DB",
                    yara_db_dirs,
                    (".yar", ".yara"),
                    self.yara_engine,
                )
            )
        if "sql" in modules:
            loaders.append(
                (
                    "SIGMA_MEMORY",
                    self.settings.rules.sigma_dirs,
                    (".yml", ".yaml"),
                    self.sigma_engine,
                )
            )

        yara_bundles: dict[tuple[str, ...], list[Any]] = {}
        for engine_name, dirs, extensions, engine in loaders:
            exclude = (
                self.settings.rules.yara_exclude
                if engine_name in ("YARA", "YARA_DB")
                else None
            )
            paths = discover_rule_files(dirs, extensions, exclude=exclude)
            if not paths:
                continue
            if engine_name in ("YARA", "YARA_DB") and hasattr(engine, "compile_many"):
                path_key = tuple(str(p) for p in paths)
                if path_key in yara_bundles:
                    for compiled in yara_bundles[path_key]:
                        self.registry.register(engine_name, compiled)
                    label = getattr(engine, "label", "")
                    label_note = f" [{label}]" if label else ""
                    log(
                        f"{engine_name}{label_note}: {len(paths)} file(s), "
                        f"{len(yara_bundles[path_key])} compiled set(s) (reused)"
                    )
                    continue
                started = time.perf_counter()
                skipped = 0

                def _on_rule_error(path: Any, exc: Exception) -> None:
                    nonlocal skipped
                    skipped += 1
                    self._skip_rule(path, exc)

                cache_dir = self.settings.rules.cache_dir if self._use_cache else None
                compiled_rules = engine.compile_many(
                    paths, on_error=_on_rule_error, cache_dir=cache_dir
                )
                yara_bundles[path_key] = compiled_rules
                elapsed = time.perf_counter() - started
                for compiled in compiled_rules:
                    self.registry.register(engine_name, compiled)
                fallback = getattr(engine, "fallback_files", 0)
                fallback_note = f", {fallback} via yara-python" if fallback else ""
                label = getattr(engine, "label", "")
                label_note = f" [{label}]" if label else ""
                log(
                    f"{engine_name}{label_note}: {len(paths)} file(s), "
                    f"{len(compiled_rules)} compiled set(s), {skipped} skipped"
                    f"{fallback_note}, {elapsed:.1f}s"
                )
                continue
            for path in paths:
                compiled = self._cache.get(str(path), config_hash) if self._use_cache else None
                if compiled is None:
                    try:
                        compiled = engine.compile(path)
                    except Exception as exc:  # skip rules that fail to compile
                        self._skip_rule(path, exc)
                        continue
                    if self._use_cache:
                        self._cache.set(str(path), config_hash, compiled)
                self.registry.register(engine_name, compiled)

        if "sql" in modules:
            for path in discover_rule_files(
                self.settings.rules.dsl_dirs, (".json", ".yaml", ".yml")
            ):
                try:
                    self.registry.register(
                        "DSL", self.dsl_engine.compile(path.read_text(encoding="utf-8"))
                    )
                except Exception as exc:
                    self._skip_rule(path, exc)

            for path in discover_rule_files(self.settings.rules.python_dirs, (".py",)):
                try:
                    self.registry.register("PYTHON", self.python_engine.compile(str(path)))
                except Exception as exc:
                    self._skip_rule(path, exc)

        self.log_sigma_rules = []
        if "logs" in modules:
            self.log_sigma_engine = SigmaEngine(mode="memory")
            for path in discover_rule_files(
                self.settings.logs.sigma_dirs, (".yml", ".yaml")
            ):
                try:
                    self.log_sigma_rules.append(self.log_sigma_engine.compile(path))
                except Exception as exc:
                    self._skip_rule(path, exc)

    async def load_iocs(self) -> None:
        """Load IOCs from every configured source and build the matcher."""

        iocs = load_configured(self.settings.iocs)

        log(
            f"IOCs: {len(iocs)} indicator(s) from "
            f"{', '.join(self.settings.iocs.dirs) or '(none)'}"
        )
        self.ioc_matcher = IOCMatcher(iocs)

    async def setup_output(self) -> None:
        """Instantiate the configured output handlers.

        When no handler is configured, an HTML summary (``results/scan_<timestamp>.html``) plus
        complete ``results/scan_<timestamp>.jsonl`` and ``.csv`` streams are
        produced, so every finding is always available.

        When pseudonymization is enabled, every handler is wrapped so it emits
        pseudonymized data; file-based handlers additionally get a second, clear
        handler and a ``.ai.*`` twin (dual output) when ``ai_output`` is set.
        Stream handlers (console, table) only ever emit the pseudonymized view.
        """

        self.output_handlers = []
        scan_id = self.checkpoint.scan_id if self.checkpoint else None

        handlers = self.settings.output.handlers
        timestamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
        if not handlers:
            # Defaults: a compact HTML summary plus complete JSONL and CSV
            # streams so every finding is always available for review/import.
            output_dir = Path(self.settings.output.output_dir).expanduser()
            handlers = [
                OutputHandlerConfig(type="html", path=str(output_dir / f"scan_{timestamp}.html")),
                OutputHandlerConfig(type="jsonl", path=str(output_dir / f"scan_{timestamp}.jsonl")),
                OutputHandlerConfig(type="csv", path=str(output_dir / f"scan_{timestamp}.csv")),
            ]

        concrete: list[AbstractOutputHandler] = []
        for handler in handlers:
            path = _expand_timestamp(handler.path, timestamp)
            if handler.type == "jsonl":
                concrete.append(JSONLHandler(path or f"results/scan_{timestamp}.jsonl"))
            elif handler.type == "csv":
                concrete.append(CSVHandler(path or f"results/scan_{timestamp}.csv"))
            elif handler.type == "sarif":
                concrete.append(SARIFHandler(path or "results.sarif"))
            elif handler.type == "console":
                concrete.append(ConsoleHandler(level=handler.level))
            elif handler.type == "html":
                concrete.append(
                    HTMLHandler(
                        path or f"results/scan_{timestamp}.html",
                        max_findings=handler.max_findings,
                        target=self._scan_target(),
                    )
                )
            elif handler.type == "table":
                if self.database is None or self.connection is None:
                    raise VindexError("The 'table' output handler requires a database connection")
                # Dedicated connection: the worker pool must not share it.
                table_connection = await self._new_connection()
                concrete.append(
                    TableHandler(
                        self.database,
                        table_connection,
                        table=handler.table or "scan_results",
                        scan_id=scan_id,
                    )
                )
            else:
                raise VindexError(f"Unknown output handler type: {handler.type}")

        # Remember where file-based reports are written so the CLI can report
        # the exact output file paths after the scan completes.
        self.output_files: list[tuple[str, str]] = []
        for config, handler in zip(handlers, concrete, strict=True):
            handler_path = getattr(handler, "path", None)
            if handler_path is not None:
                self.output_files.append((config.type, str(handler_path)))

        # Initialize concrete handlers before wrapping: the wrapper does not
        # expose ``initialize`` and only the table handler needs it.
        for handler in concrete:
            initialize = getattr(handler, "initialize", None)
            if initialize is not None:
                await initialize()

        pseudo_config = self.settings.pseudonymization
        if not pseudo_config.enabled or scan_id is None:
            self.output_handlers = concrete
            return

        from vindex.pseudo import Pseudonymizer, PseudonymizingHandler

        self._pseudonymizer = Pseudonymizer(
            scan_id=scan_id,
            mapping_dir=Path(pseudo_config.mapping_dir).expanduser(),
            config=pseudo_config,
        )

        # Dual output: a clear handler (unwrapped) plus a pseudonymized twin for
        # every file-based handler. The clear handler keeps the original data for
        # internal use; the twin carries the .ai.* report for LLM submission.
        wrapped: list[AbstractOutputHandler] = []
        for handler in concrete:
            ai_twin = self._make_ai_twin(handler, pseudo_config.ai_suffix)
            if ai_twin is not None and pseudo_config.ai_output:
                wrapped.append(handler)  # clear, original data
                wrapped.append(
                    PseudonymizingHandler(ai_twin, self._pseudonymizer)
                )
            else:
                # Stream handlers (console/table) and ai_output-disabled setups
                # emit only the pseudonymized view.
                wrapped.append(PseudonymizingHandler(handler, self._pseudonymizer))

        self.output_handlers = wrapped

    @staticmethod
    def _sanitize_uri(uri: str) -> str:
        """Strip credentials from a connection URI so it is safe to display."""

        try:
            parts = urlsplit(uri)
        except ValueError:
            return uri
        if parts.username is None and parts.password is None:
            return uri
        netloc = parts.hostname or ""
        if parts.port:
            netloc = f"{netloc}:{parts.port}"
        return parts._replace(netloc=netloc).geturl()

    def _scan_target(self) -> str:
        """Human-readable description of what this scan targets.

        Combines the database, file paths and log paths from the configuration
        so an archived HTML report stays self-describing (which host/path was
        scanned). Credentials are stripped from any database URI.
        """

        settings = self.settings
        modules = settings.scan.modules
        parts: list[str] = []
        if "sql" in modules:
            db = settings.database
            if db.uri:
                parts.append(f"db:{self._sanitize_uri(db.uri)}")
            elif db.type or db.host:
                location = db.host or ""
                if db.port:
                    location = f"{location}:{db.port}" if location else str(db.port)
                if db.database:
                    location = f"{location}/{db.database}" if location else db.database
                parts.append(f"db:{db.type or 'database'}://{location}".rstrip("/"))
        if "files" in modules and settings.files.paths:
            parts.append("files: " + ", ".join(settings.files.paths))
        if "logs" in modules and settings.logs.paths:
            parts.append("logs: " + ", ".join(settings.logs.paths))
        return "  \u00b7  ".join(part for part in parts if part)

    @staticmethod
    def _make_ai_twin(handler: AbstractOutputHandler, suffix: str) -> AbstractOutputHandler | None:
        """Build a same-type handler writing to the ``.ai.*`` path, if file-based."""

        path = getattr(handler, "path", None)
        if path is None:
            return None
        ai_path = _ai_output_path(str(path), suffix)
        if isinstance(handler, JSONLHandler):
            return JSONLHandler(ai_path)
        if isinstance(handler, CSVHandler):
            return CSVHandler(ai_path)
        if isinstance(handler, SARIFHandler):
            return SARIFHandler(ai_path)
        if isinstance(handler, HTMLHandler):
            return HTMLHandler(
                ai_path,
                max_findings=handler.max_findings,
                target=getattr(handler, "target", None),
                host=getattr(handler, "host", None),
            )
        return None

    # -- table discovery ----------------------------------------------------

    async def discover_tables(self) -> list[TableSpec]:
        """Discover tables matching the configured include/exclude patterns."""

        if self.database is None or self.connection is None:
            raise DatabaseError("Not connected to a database")

        patterns = self.settings.scan.tables
        exclude = self.settings.scan.exclude_tables
        targets: list[tuple[str, str | None]] = []
        listed_by_schema: dict[str | None, list[str]] = {}

        async def _list_schema(schema_name: str | None) -> list[str]:
            if schema_name not in listed_by_schema:
                listed_by_schema[schema_name] = await self.database.list_tables(  # type: ignore[union-attr]
                    self.connection, schema_name  # type: ignore[arg-type]
                )
            return listed_by_schema[schema_name]

        for pattern in patterns:
            if "." in pattern:
                schema, table_pat = pattern.split(".", 1)
            else:
                schema, table_pat = None, pattern

            if any(ch in table_pat for ch in ("*", "?", "[")):
                for table in await _list_schema(schema):
                    if table_pat == "*" or self._match_glob(table, table_pat):
                        targets.append((table, schema))
            else:
                targets.append((table_pat, schema))

        specs: list[TableSpec] = []
        seen: set[tuple[str, str | None]] = set()
        for table_name, schema in targets:
            if (table_name, schema) in seen:
                continue
            seen.add((table_name, schema))
            qualified = f"{schema}.{table_name}" if schema else table_name
            if any(
                self._match_glob(table_name, pat) or self._match_glob(qualified, pat)
                for pat in exclude
            ):
                continue
            columns = await self.database.get_columns(self.connection, table_name, schema)
            row_count = await self.database.estimate_row_count(
                self.connection, table_name, schema
            )
            specs.append(
                TableSpec(name=table_name, schema=schema, columns=columns, row_count=row_count)
            )
        return specs

    @staticmethod
    def _match_glob(name: str, pattern: str) -> bool:
        import fnmatch

        return fnmatch.fnmatch(name, pattern)

    # -- per-table scan -----------------------------------------------------

    def _sigma_filter(
        self, spec: TableSpec, sigma_rules: list[Any]
    ) -> tuple[str | None, list[Any] | None]:
        """Build a DB-side pre-filter from Sigma rules.

        Push-down is only safe when Sigma is the *only* active engine: the
        filter reduces the rows seen by every engine, so DSL/IOC/YARA/Python
        rules would miss rows otherwise. It also requires every Sigma rule to
        be translatable; a single untranslatable rule disables push-down for
        the table so that no match can be lost.
        """

        if not sigma_rules or self.database is None:
            return None, None
        if self.settings.rules.sigma_mode not in ("sql", "auto"):
            return None, None
        if self.registry is not None and any(
            self.registry.get(engine) for engine in ("YARA_DB", "DSL", "PYTHON")
        ):
            return None, None
        if self.ioc_matcher is not None and self.ioc_matcher.iocs:
            return None, None

        columns = [column.name for column in spec.columns]
        quote = self.database.quote_identifier
        clauses: list[str] = []
        params: list[Any] = []

        for compiled in sigma_rules:
            translated = self.sigma_engine.to_sql(
                compiled.detection, columns, quote, source=compiled.rule_id
            )
            if translated is None:
                return None, None  # fail closed: full scan keeps matches intact
            sql, rule_params = translated
            clauses.append(f"({sql})")
            params.extend(rule_params)

        if not clauses:
            return None, None
        return " OR ".join(clauses), params

    @staticmethod
    def _primary_key(spec: TableSpec, row: dict[str, Any]) -> Any:
        """Extract the primary key value(s) for a row."""

        pk_columns = [c.name for c in spec.columns if c.is_primary_key]
        if not pk_columns:
            return row.get("id")
        values = [row.get(name) for name in pk_columns]
        return values[0] if len(values) == 1 else dict(zip(pk_columns, values, strict=True))

    async def _emit(self, match: RuleMatch) -> None:
        """Send a match to every output handler, awaiting async handlers."""

        async with self._output_lock:
            for handler in self.output_handlers:
                async_write = getattr(handler, "write_match_async", None)
                if async_write is not None:
                    result = async_write(match)
                    if inspect.isawaitable(result):
                        await result
                else:
                    handler.write_match(match)

    async def scan_table(
        self, spec: TableSpec, connection: AbstractConnection | None = None
    ) -> ScanResult:
        """Scan a single table end-to-end.

        ``connection`` lets each worker use its own database connection: the
        supported drivers are not safe for concurrent use of a single one.
        """

        result = ScanResult(
            table=spec.name,
            schema=spec.schema,
            rows_scanned=0,
            columns_scanned=len(spec.columns),
        )

        active_connection = connection or self.connection
        if self.database is None or active_connection is None:
            result.errors.append("Not connected to a database")
            return result
        if self.registry is None:
            result.errors.append("Rules not loaded")
            return result

        checkpoint = None
        if self.settings.scan.resume and self.checkpoint is not None:
            checkpoint = self.checkpoint.get(spec.name, spec.schema)

        text_columns = [c.name for c in spec.columns if c.generic_type in ("TEXT", "JSON")]
        binary_columns = [
            c.name for c in spec.columns if c.generic_type in ("BINARY", "TEXT", "JSON")
        ]
        pk_columns = [c.name for c in spec.columns if c.is_primary_key]

        total_rows = checkpoint.get("rows_processed", 0) if checkpoint else 0
        last_pk: Any = checkpoint.get("last_pk") if checkpoint else None

        yara_rules = self.registry.get("YARA_DB")
        available_fields = {c.name.lower() for c in spec.columns}
        overridden_fields: set[str] = set()
        for field, column in self.settings.sigma_mapping.overrides.items():
            segment = column.rsplit(".", 1)[-1].lower()
            if column.lower() in available_fields or segment in available_fields:
                available_fields.add(field.lower())
                overridden_fields.add(field.lower())
        sigma_rules = [
            compiled
            for compiled in self.registry.get("SIGMA_MEMORY")
            if (
                _sql_logsource_applies(compiled.logsource)
                or any(f.lower() in overridden_fields for f in compiled.gate_fields)
            )
            and (
                not compiled.gate_enabled
                or any(f.lower() in available_fields for f in compiled.gate_fields)
            )
        ]
        dsl_rules = self.registry.get("DSL")
        python_rules = self.registry.get("PYTHON")

        where_sql, where_params = self._sigma_filter(spec, sigma_rules)

        pk_column = pk_columns[0] if len(pk_columns) == 1 else None

        stream = self.database.stream_table(
            active_connection,
            spec.name,
            self.settings.scan.batch_size,
            columns=None,
            schema=spec.schema,
            checkpoint=checkpoint,
            where=where_sql,
            params=where_params,
            pk_column=pk_column,
        )
        prefetch: asyncio.Task[Any] | None = None
        try:
            next_batch = await anext(stream, None)
            while next_batch is not None:
                batch = next_batch
                prefetch = asyncio.create_task(anext(stream, None))
                batch.pk_values = [self._primary_key(spec, row) for row in batch.rows]
                matches: list[RuleMatch] = []

                if yara_rules and binary_columns:
                    for compiled in yara_rules:
                        matches.extend(
                            await self.yara_engine.scan_batch(
                                batch, compiled, columns=binary_columns
                            )
                        )

                if sigma_rules:
                    prepared_sigma_rows = self.sigma_engine.prepare_batch(batch.rows)
                    for compiled in sigma_rules:
                        for m in await self.sigma_engine.scan_batch(
                            batch, compiled, prepared_rows=prepared_sigma_rows
                        ):
                            # Suppress SQL-injection Sigma matches on benign CMS
                            # text fields (Joomla chronoforms/content/overrider
                            # /ucm_history with HTML/JSON content). FP recognition
                            # lives in vindex code, not in the downloaded rule YAML.
                            if _is_sigma_sql_keyword_fp(m, batch.rows):
                                continue
                            matches.append(m)

                for compiled in dsl_rules:
                    matches.extend(await self.dsl_engine.scan_batch(batch, compiled))

                for compiled in python_rules:
                    matches.extend(await self.python_engine.scan_batch(batch, compiled))

                if self.ioc_matcher is not None and text_columns:
                    ioc_matcher = self.ioc_matcher
                    pk_values = batch.pk_values
                    rows = batch.rows

                    def _match_ioc_batch(
                        ioc_matcher=ioc_matcher,
                        pk_values=pk_values,
                        rows=rows,
                        text_columns=text_columns,
                    ) -> list[RuleMatch]:
                        found: list[RuleMatch] = []
                        for index, row in enumerate(rows):
                            for match in ioc_matcher.match_row(row, text_columns):
                                match.row_pk = pk_values[index] if pk_values else None
                                match.row_index = index
                                found.append(match)
                        return found

                    if len(rows) >= 50:
                        matches.extend(await asyncio.to_thread(_match_ioc_batch))
                    else:
                        matches.extend(_match_ioc_batch())

                for match in matches:
                    if not match.table:
                        match.table = batch.table
                    # Enrich metadata so downstream outputs (e.g. the HTML
                    # report) can point a reviewer at the exact row.
                    if spec.schema and "schema" not in match.meta:
                        match.meta["schema"] = spec.schema
                    if pk_columns and "pk_columns" not in match.meta:
                        match.meta["pk_columns"] = list(pk_columns)
                    # Attach the full source row so outputs can show the actual
                    # result (the evidence), not only which rule fired.
                    if (
                        match.row_index is not None
                        and "row_data" not in match.meta
                        and 0 <= match.row_index < len(batch.rows)
                    ):
                        match.meta["row_data"] = _truncate_row(batch.rows[match.row_index])
                    result.matches.append(match)
                    await self._emit(match)

                total_rows += len(batch.rows)
                result.rows_scanned += len(batch.rows)
                self.progress.advance("sql", len(batch.rows))
                if batch.rows:
                    last_pk = self._primary_key(spec, batch.rows[-1])

                if self.checkpoint is not None:
                    self.checkpoint.save(
                        spec.name,
                        spec.schema,
                        last_pk,
                        batch.offset + len(batch.rows),
                        total_rows,
                    )

                next_batch = await prefetch
                prefetch = None

        except Exception as exc:  # pragma: no cover - runtime/driver specific
            result.errors.append(f"{type(exc).__name__}: {exc}")
        finally:
            if prefetch is not None and not prefetch.done():
                prefetch.cancel()
                try:
                    await prefetch
                except (asyncio.CancelledError, Exception):
                    pass
            aclose = getattr(stream, "aclose", None)
            if aclose is not None:
                await aclose()

        async with self._output_lock:
            for handler in self.output_handlers:
                handler.write_result(result)

        return result

    # -- orchestration -------------------------------------------------------

    async def run_scenarios(self, tables: list[str]) -> list[ScanResult]:
        """Run the configured correlation scenarios and emit their findings."""

        if self.database is None or self.connection is None:
            return []

        scenarios = ScenarioLoader.load(self.settings)
        if not scenarios:
            return []

        engine = ScenarioEngine(self.database, default_limit=self.settings.scenarios.limit)
        results: list[ScanResult] = []
        skipped = 0
        empty = 0
        for scenario in scenarios:
            outcome = await engine.run(self.connection, scenario, tables)
            if outcome.skipped:
                skipped += 1
                continue
            if outcome.rows == 0 and not outcome.matches and not outcome.error:
                empty += 1
                continue
            result = ScanResult(
                table=f"scenario:{scenario.name}",
                schema=None,
                rows_scanned=outcome.rows,
                matches=outcome.matches,
                errors=[outcome.error] if outcome.error else [],
            )
            for match in outcome.matches:
                await self._emit(match)
            async with self._output_lock:
                for handler in self.output_handlers:
                    handler.write_result(result)
            results.append(result)
        log(
            f"scenarios: {len(scenarios) - skipped} run, {len(results)} reported, "
            f"{empty} without rows, {skipped} skipped (not applicable or tables missing)"
        )
        return results

    async def scan(self) -> list[ScanResult]:
        """Run the enabled modules: SQL, files and/or logs."""

        modules = self._modules()
        reset_clock()
        self.progress = ScanProgress()
        try:
            await self.load_rules()
            await self.load_iocs()

            self.checkpoint = CheckpointManager(scan_id=self.settings.scan.scan_id)
            if "sql" in modules and self.database is None:
                await self.connect()
            await self.setup_output()

            # Modules are independent (DB connection pool, file pipeline, log
            # stream) and are dominated by different resources: CPU for files,
            # network/CPU for the database, I/O for logs. Running them
            # concurrently overlaps those costs instead of adding them up.
            jobs: list[tuple[str, Any]] = []
            if "sql" in modules:
                jobs.append(("sql", self._scan_sql()))
            if "files" in modules:
                jobs.append(("files", self._scan_files()))
            if "logs" in modules:
                jobs.append(("logs", self._scan_logs()))

            results: list[ScanResult] = []
            self.progress.start()
            try:
                outcomes = await asyncio.gather(
                    *(job for _name, job in jobs), return_exceptions=True
                )
            finally:
                self.progress.stop()
            for (name, _job), outcome in zip(jobs, outcomes, strict=True):
                if isinstance(outcome, BaseException):
                    results.append(
                        ScanResult(
                            table=name,
                            schema=None,
                            rows_scanned=0,
                            errors=[f"{type(outcome).__name__}: {outcome}"],
                        )
                    )
                else:
                    results.extend(outcome)

            # A DB reference to a script and the file scan are two halves of the
            # same artifact: join them once both modules have finished.
            if "sql" in modules and "files" in modules:
                from vindex.core.correlation import correlate_db_files

                correlation = correlate_db_files(results, self.settings)
                if correlation is not None:
                    results.append(correlation)
                    await self._publish([correlation])
            return results
        finally:
            for handler in self.output_handlers:
                try:
                    handler.finalize()
                except Exception as exc:  # pragma: no cover - best effort on teardown
                    log(f"output finalize error: {exc}")
            if self._pseudonymizer is not None:
                try:
                    self._pseudonymizer.close()
                except Exception:  # pragma: no cover - best effort on teardown
                    pass
                self._pseudonymizer = None
            await self.close()

    async def _scan_sql(self) -> list[ScanResult]:
        if self.database is None or self.connection is None:
            await self.connect()

        specs = await self.discover_tables()
        estimated_rows = sum(spec.row_count or 0 for spec in specs)
        self.progress.add(
            "sql",
            self._db_label(),
            unit="rows",
            total=estimated_rows or None,
        )
        tables_done = 0

        pool_size = max(
            1, min(self.settings.scan.effective_max_workers, len(specs) or 1)
        )
        extra_connections = await asyncio.gather(
            *(self._new_connection() for _ in range(pool_size - 1))
        )
        available: asyncio.Queue[AbstractConnection] = asyncio.Queue()
        for connection in [self.connection, *extra_connections]:
            if connection is not None:
                available.put_nowait(connection)

        async def _scan_one(spec: TableSpec) -> ScanResult:
            nonlocal tables_done
            connection = await available.get()
            try:
                return await self.scan_table(spec, connection)
            finally:
                tables_done += 1
                self.progress.set_detail(
                    "sql", f"{tables_done}/{len(specs)} tables · last {spec.name}"
                )
                available.put_nowait(connection)

        raw_results = await asyncio.gather(
            *(_scan_one(spec) for spec in specs), return_exceptions=True
        )

        results: list[ScanResult] = []
        for item in raw_results:
            if isinstance(item, BaseException):
                results.append(
                    ScanResult(table="", schema=None, rows_scanned=0, errors=[str(item)])
                )
            else:
                results.append(item)

        # Schema objects (triggers, events, routines, views, UDFs) are not rows,
        # so they are scanned after the table pass, with the same connection.
        if self.database is not None and self.connection is not None:
            from vindex.db.objects import scan_db_objects

            schema = specs[0].schema if specs else None
            self.progress.add("schema", "schema", unit="obj", total=1)
            try:
                object_matches = await scan_db_objects(self.database, self.connection, schema)
            except Exception as exc:  # pragma: no cover - driver specific
                object_matches = []
                results.append(
                    ScanResult(
                        table="db_object",
                        schema=schema,
                        rows_scanned=0,
                        errors=[f"{type(exc).__name__}: {exc}"],
                    )
                )
            if object_matches:
                for match in object_matches:
                    if schema and "schema" not in match.meta:
                        match.meta["schema"] = schema
                object_result = ScanResult(
                    table="db_object",
                    schema=schema,
                    rows_scanned=0,
                    matches=object_matches,
                )
                results.append(object_result)
                await self._publish([object_result])
            self.progress.advance("schema", 1)
            self.progress.finish(
                "schema",
                f"schema: {len(object_matches) if object_matches else 0} object match(es)",
            )

        self.progress.finish(
            "sql",
            f"{self._db_label()} done: {len(specs)} table(s), "
            f"{sum(r.rows_scanned for r in results):,} row(s), "
            f"{sum(len(r.matches) for r in results):,} match(es)",
        )
        if self.settings.scenarios.enabled:
            results.extend(await self.run_scenarios([spec.name for spec in specs]))
        return results

    def _db_label(self) -> str:
        """Short database name for progress lines (no credentials)."""

        uri = self.settings.database.uri or ""
        name = urlsplit(uri).path.strip("/") if "://" in uri else ""
        name = name.rsplit("/", 1)[-1]  # SQLite paths: show the file name only
        return f"DB {name or self.settings.database.type or 'sql'}"

    async def _scan_files(self) -> list[ScanResult]:
        from vindex.core.file_scanner import ErrorMatch, FileScanner

        scanner = FileScanner(
            self.settings,
            [rule for rule in self.registry.get("YARA")],
            self.ioc_matcher,
        )

        done_files = 0
        from vindex.core.paths import expand_paths

        try:
            _paths = list(
                expand_paths(
                    self.settings.files.paths,
                    exclude=self.settings.files.exclude,
                    follow_symlinks=self.settings.files.follow_symlinks,
                )
            )
            _total = len(_paths)
        except Exception:
            _total = None
        self.progress.add("files", "files", unit="files", total=_total)

        async def _emit_chunk(results: list[Any]) -> None:
            nonlocal done_files
            done_files += len(results)
            found: list[RuleMatch] = []
            for item in results:
                if isinstance(item, ErrorMatch):
                    found_errors.append(item.error)
                else:
                    found.extend(item)
            if found:
                await self._publish(
                    [
                        ScanResult(
                            table="files",
                            schema=None,
                            rows_scanned=0,
                            matches=found,
                        )
                    ]
                )
            self.progress.advance(
                "files",
                len(results),
                detail=f"{scanner.stats.get('bytes', 0) / 1_048_576:,.1f} MB",
            )

        found_errors: list[str] = []
        started = time.perf_counter()
        try:
            result = await scanner.scan(on_chunk=_emit_chunk)
        finally:
            scanner.close()
        result.errors.extend(found_errors)
        elapsed = time.perf_counter() - started
        stats = scanner.stats
        mb = stats["bytes"] / 1_048_576 if "bytes" in stats else 0.0
        self.progress.finish(
            "files",
            f"files: {result.rows_scanned:,} file(s), {mb:,.1f} MB in {elapsed:.1f}s "
            f"({mb / elapsed if elapsed else 0:.1f} MB/s); "
            f"enumerate {stats['enumerate']:.1f}s, read {stats['read']:.1f}s, "
            f"hash {stats['hash']:.1f}s, yara {stats['yara']:.1f}s, "
            f"ioc {stats['ioc']:.1f}s (worker time)",
        )
        result.bytes_scanned = int(stats.get("bytes", 0))
        result.files_scanned = result.rows_scanned
        result.duration = elapsed
        async with self._output_lock:
            for handler in self.output_handlers:
                handler.write_result(result)
        return [result]

    async def _scan_logs(self) -> list[ScanResult]:
        from vindex.core.log_scanner import LogScanner

        scanner = LogScanner(
            self.settings,
            self.log_sigma_engine,
            self.log_sigma_rules,
            self.ioc_matcher,
            verbose=self.verbose,
            progress=self.progress,
        )
        started = time.perf_counter()
        results = await scanner.scan()
        elapsed = time.perf_counter() - started
        for result in results:
            self.progress.finish(
                "logs",
                f"logs: {result.files_scanned:,} file(s), {result.rows_scanned:,} line(s), "
                f"{len(result.matches):,} match(es) in {elapsed:.1f}s",
            )
        # Set the duration before publishing: the HTML handler reads it from
        # write_result() to compute the wall-clock coverage.
        for result in results:
            result.duration = elapsed
        await self._publish(results)
        return results

    async def _publish(self, results: list[ScanResult]) -> None:
        """Emit matches for modules that produce aggregated results."""

        for result in results:
            for match in result.matches:
                await self._emit(match)
            async with self._output_lock:
                for handler in self.output_handlers:
                    handler.write_result(result)
