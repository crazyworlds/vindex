"""Core scanner: orchestrates DB introspection, rule engines, IOC matching, and output."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

from vindex.checkpoint.manager import CheckpointManager
from vindex.config import VindexSettings, load_config
from vindex.db.base import AbstractConnection, AbstractDatabase
from vindex.db.factory import create_database
from vindex.exceptions import DatabaseError, VindexError
from vindex.ioc.loader import IOCLoader
from vindex.ioc.matcher import IOCMatcher
from vindex.models import RuleMatch, ScanResult, TableSpec
from vindex.output.base import AbstractOutputHandler
from vindex.output.console import ConsoleHandler
from vindex.output.html import HTMLHandler
from vindex.output.jsonl import JSONLHandler
from vindex.output.sarif import SARIFHandler
from vindex.output.table import TableHandler
from vindex.rules.compiler_cache import RuleCache
from vindex.rules.dsl_engine import DslEngine
from vindex.rules.python_engine import PythonEngine
from vindex.rules.registry import RuleRegistry, discover_rule_files
from vindex.rules.sigma_engine import SigmaEngine
from vindex.rules.yara_engine import YaraEngine
from vindex.scenarios import ScenarioEngine, ScenarioLoader
from vindex.utils.mapping import SigmaFieldMapper

# Per-value and per-row caps for the full-row "result" attached to each match.
# Large TEXT/JSON blobs are truncated so a finding stays readable and the report
# file stays a sensible size; the locator still lets a reviewer pull the full row.
_ROW_VALUE_LIMIT = 4096
_ROW_MAX_COLUMNS = 256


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

    def __init__(self, settings: VindexSettings | None = None, use_cache: bool = True) -> None:
        self.settings = settings or load_config()
        self.database: AbstractDatabase | None = None
        self.connection: AbstractConnection | None = None
        self._connections: list[AbstractConnection] = []
        self.registry: RuleRegistry | None = None
        self.ioc_matcher: IOCMatcher | None = None
        self.checkpoint: CheckpointManager | None = None
        self.output_handlers: list[AbstractOutputHandler] = []
        self.sigma_mapper: SigmaFieldMapper | None = None
        self.yara_engine = YaraEngine(
            max_blob_size=self.settings.scan.yara_max_blob_size,
            chunk_size=self.settings.scan.yara_chunk_size,
        )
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
            "sigma_dirs": self.settings.rules.sigma_dirs,
            "logs_sigma_dirs": self.settings.logs.sigma_dirs,
            "sigma_mode": self.settings.rules.sigma_mode,
            "dsl_dirs": self.settings.rules.dsl_dirs,
            "python_dirs": self.settings.rules.python_dirs,
            "sigma_mapping": self.settings.sigma_mapping.model_dump(),
        }
        return self._cache.config_hash(cfg)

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
        if modules & {"sql", "files"}:
            loaders.append(
                ("YARA", self.settings.rules.yara_dirs, (".yar", ".yara"), self.yara_engine)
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

        for engine_name, dirs, extensions, engine in loaders:
            for path in discover_rule_files(dirs, extensions):
                compiled = self._cache.get(str(path), config_hash) if self._use_cache else None
                if compiled is None:
                    compiled = engine.compile(path)
                    if self._use_cache:
                        self._cache.set(str(path), config_hash, compiled)
                self.registry.register(engine_name, compiled)

        if "sql" in modules:
            for path in discover_rule_files(
                self.settings.rules.dsl_dirs, (".json", ".yaml", ".yml")
            ):
                self.registry.register(
                    "DSL", self.dsl_engine.compile(path.read_text(encoding="utf-8"))
                )

            for path in discover_rule_files(self.settings.rules.python_dirs, (".py",)):
                self.registry.register("PYTHON", self.python_engine.compile(str(path)))

        self.log_sigma_rules = []
        if "logs" in modules:
            self.log_sigma_engine = SigmaEngine(mode="memory")
            for path in discover_rule_files(
                self.settings.logs.sigma_dirs, (".yml", ".yaml")
            ):
                self.log_sigma_rules.append(self.log_sigma_engine.compile(path))

    async def load_iocs(self) -> None:
        """Load IOCs from every configured source and build the matcher."""

        iocs: list[Any] = []
        for directory in self.settings.iocs.dirs:
            iocs.extend(IOCLoader.load_directory(directory))

        sources = (
            (self.settings.iocs.csv_files, IOCLoader.load_csv),
            (self.settings.iocs.misp_files, IOCLoader.load_misp_json),
            (self.settings.iocs.stix_files, IOCLoader.load_stix2),
        )
        for files, loader in sources:
            for file_path in files:
                if Path(file_path).expanduser().exists():
                    iocs.extend(loader(file_path))

        self.ioc_matcher = IOCMatcher(iocs)

    async def setup_output(self) -> None:
        """Instantiate the configured output handlers."""

        self.output_handlers = []
        scan_id = self.checkpoint.scan_id if self.checkpoint else None

        for handler in self.settings.output.handlers:
            if handler.type == "jsonl":
                self.output_handlers.append(JSONLHandler(handler.path or "results.jsonl"))
            elif handler.type == "sarif":
                self.output_handlers.append(SARIFHandler(handler.path or "results.sarif"))
            elif handler.type == "console":
                self.output_handlers.append(ConsoleHandler(level=handler.level))
            elif handler.type == "html":
                self.output_handlers.append(HTMLHandler(handler.path or "report.html"))
            elif handler.type == "table":
                if self.database is None or self.connection is None:
                    raise VindexError("The 'table' output handler requires a database connection")
                # Dedicated connection: the worker pool must not share it.
                table_connection = await self._new_connection()
                self.output_handlers.append(
                    TableHandler(
                        self.database,
                        table_connection,
                        table=handler.table or "scan_results",
                        scan_id=scan_id,
                    )
                )
            else:
                raise VindexError(f"Unknown output handler type: {handler.type}")

        for handler in self.output_handlers:
            initialize = getattr(handler, "initialize", None)
            if initialize is not None:
                await initialize()

    # -- table discovery ----------------------------------------------------

    async def discover_tables(self) -> list[TableSpec]:
        """Discover tables matching the configured include/exclude patterns."""

        if self.database is None or self.connection is None:
            raise DatabaseError("Not connected to a database")

        patterns = self.settings.scan.tables
        exclude = self.settings.scan.exclude_tables
        targets: list[tuple[str, str | None]] = []

        expand_all = any(p == "*" for p in patterns)
        if expand_all:
            for table in await self.database.list_tables(self.connection, None):
                targets.append((table, None))
        for pattern in patterns:
            if pattern == "*":
                continue
            if "." in pattern:
                schema, table = pattern.split(".", 1)
                targets.append((table, schema))
            else:
                targets.append((pattern, None))

        specs: list[TableSpec] = []
        seen: set[tuple[str, str | None]] = set()
        for table_name, schema in targets:
            if (table_name, schema) in seen:
                continue
            seen.add((table_name, schema))
            if any(self._match_glob(table_name, pat) for pat in exclude):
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
            self.registry.get(engine) for engine in ("YARA", "DSL", "PYTHON")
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

        for handler in self.output_handlers:
            async_write = getattr(handler, "write_match_async", None)
            if async_write is not None:
                await async_write(match)
            else:
                handler.write_match(match)

    async def scan_table(
        self, spec: TableSpec, connection: AbstractConnection | None = None
    ) -> ScanResult:
        """Scan a single table end-to-end.

        ``connection`` lets each worker use its own database connection: the
        supported drivers are not safe for concurrent use of a single one.
        """

        result = ScanResult(table=spec.name, schema=spec.schema, rows_scanned=0)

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

        yara_rules = self.registry.get("YARA")
        sigma_rules = self.registry.get("SIGMA_MEMORY")
        dsl_rules = self.registry.get("DSL")
        python_rules = self.registry.get("PYTHON")

        where_sql, where_params = self._sigma_filter(spec, sigma_rules)

        try:
            async for batch in self.database.stream_table(
                active_connection,
                spec.name,
                self.settings.scan.batch_size,
                columns=None,
                schema=spec.schema,
                checkpoint=checkpoint,
                where=where_sql,
                params=where_params,
            ):
                batch.pk_values = [self._primary_key(spec, row) for row in batch.rows]
                matches: list[RuleMatch] = []

                if yara_rules and binary_columns:
                    for compiled in yara_rules:
                        matches.extend(await self.yara_engine.scan_batch(batch, compiled))

                for compiled in sigma_rules:
                    matches.extend(await self.sigma_engine.scan_batch(batch, compiled))

                for compiled in dsl_rules:
                    matches.extend(await self.dsl_engine.scan_batch(batch, compiled))

                for compiled in python_rules:
                    matches.extend(await self.python_engine.scan_batch(batch, compiled))

                if self.ioc_matcher is not None and text_columns:
                    for index, row in enumerate(batch.rows):
                        for match in self.ioc_matcher.match_row(row, text_columns):
                            match.row_pk = batch.pk_values[index] if batch.pk_values else None
                            match.row_index = index
                            matches.append(match)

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

        except Exception as exc:  # pragma: no cover - runtime/driver specific
            result.errors.append(f"{type(exc).__name__}: {exc}")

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
        for scenario in scenarios:
            outcome = await engine.run(self.connection, scenario, tables)
            if outcome.rows == 0 and not outcome.matches and not outcome.error:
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
            results.append(result)
        return results

    async def scan(self) -> list[ScanResult]:
        """Run the enabled modules: SQL, files and/or logs."""

        modules = self._modules()
        try:
            await self.load_rules()
            await self.load_iocs()

            self.checkpoint = CheckpointManager(scan_id=self.settings.scan.scan_id)
            if "sql" in modules and self.database is None:
                await self.connect()
            await self.setup_output()

            results: list[ScanResult] = []
            if "sql" in modules:
                results.extend(await self._scan_sql())
            if "files" in modules:
                results.extend(await self._scan_files())
            if "logs" in modules:
                results.extend(await self._scan_logs())
            return results
        finally:
            for handler in self.output_handlers:
                handler.finalize()
            await self.close()

    async def _scan_sql(self) -> list[ScanResult]:
        if self.database is None or self.connection is None:
            await self.connect()

        specs = await self.discover_tables()

        pool_size = max(1, min(self.settings.scan.max_workers, len(specs) or 1))
        extra_connections = [await self._new_connection() for _ in range(pool_size - 1)]
        available: asyncio.Queue[AbstractConnection] = asyncio.Queue()
        for connection in [self.connection, *extra_connections]:
            if connection is not None:
                available.put_nowait(connection)

        async def _scan_one(spec: TableSpec) -> ScanResult:
            connection = await available.get()
            try:
                return await self.scan_table(spec, connection)
            finally:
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

        if self.settings.scenarios.enabled:
            results.extend(await self.run_scenarios([spec.name for spec in specs]))
        return results

    async def _scan_files(self) -> list[ScanResult]:
        from vindex.core.file_scanner import FileScanner

        scanner = FileScanner(
            self.settings,
            [rule for rule in self.registry.get("YARA")],
            self.ioc_matcher,
        )
        results = await scanner.scan()
        await self._publish(results)
        return results

    async def _scan_logs(self) -> list[ScanResult]:
        from vindex.core.log_scanner import LogScanner

        scanner = LogScanner(
            self.settings,
            self.log_sigma_engine,
            self.log_sigma_rules,
            self.ioc_matcher,
        )
        results = await scanner.scan()
        await self._publish(results)
        return results

    async def _publish(self, results: list[ScanResult]) -> None:
        """Emit matches for modules that produce aggregated results."""

        for result in results:
            for match in result.matches:
                await self._emit(match)
            for handler in self.output_handlers:
                handler.write_result(result)
