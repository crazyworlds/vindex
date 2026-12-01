"""Core scanner: orchestrates DB introspection, rule engines, IOC matching, and output."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any

from vindex.checkpoint.manager import CheckpointManager
from vindex.config import load_config, VindexSettings
from vindex.db.base import AbstractDatabase, AbstractConnection
from vindex.db.factory import create_database
from vindex.exceptions import DatabaseError, RuleError, VindexError
from vindex.ioc.loader import IOCLoader
from vindex.ioc.matcher import IOCMatcher
from vindex.models import (
    ColumnInfo,
    RuleMatch,
    RowBatch,
    ScanResult,
    TableSpec,
)
from vindex.output.base import AbstractOutputHandler
from vindex.rules.base import AbstractRuleEngine, CompiledRule
from vindex.rules.compiler_cache import RuleCache
from vindex.rules.dsl_engine import DslEngine
from vindex.rules.python_engine import PythonEngine
from vindex.rules.registry import RuleRegistry, discover_rule_files
from vindex.rules.sigma_engine import SigmaEngine
from vindex.rules.yara_engine import YaraEngine
from vindex.utils.mapping import SigmaFieldMapper


class Scanner:
    """Main scan orchestration.

    Coordinates database access, rule engines, IOC matching, checkpointing,
    and output handlers across one or more tables.
    """

    def __init__(self, settings: VindexSettings | None = None) -> None:
        self.settings = settings or load_config()
        self.database: AbstractDatabase | None = None
        self.connection: AbstractConnection | None = None
        self.registry: RuleRegistry | None = None
        self.ioc_matcher: IOCMatcher | None = None
        self.checkpoint: CheckpointManager | None = None
        self.output_handlers: list[AbstractOutputHandler] = []
        self.sigma_mapper: SigmaFieldMapper | None = None
        self._cache = RuleCache(
            self.settings.rules.cache_dir,
        )

    # -- lifecycle ---------------------------------------------------------

    async def connect(self) -> None:
        """Connect to the configured database."""

        uri = self.settings.database.uri
        if not uri:
            raise DatabaseError("No database.uri configured")
        self.database = create_database(uri)
        self.connection = await self.database.connect(uri)

    async def close(self) -> None:
        """Close the database connection."""

        if self.connection is not None:
            await self.connection.close()
            self.connection = None

    # -- setup -------------------------------------------------------------

    async def load_rules(self) -> None:
        """Load and compile all rules from configured directories."""

        self.registry = RuleRegistry()
        config_hash = self._rule_config_hash()

        # YARA
        yara_files = discover_rule_files(
            self.settings.rules.yara_dirs, (".yar", ".yara")
        )
        yara_engine = YaraEngine(
            max_blob_size=self.settings.scan.yara_max_blob_size,
            chunk_size=self.settings.scan.yara_chunk_size,
        )
        for f in yara_files:
            cached = self._cache.get(str(f), config_hash)
            if cached is not None:
                self.registry.register("YARA", cached)
                continue
            compiled = yara_engine.compile(f)
            self._cache.set(str(f), config_hash, compiled)
            self.registry.register("YARA", compiled)

        # Sigma
        sigma_files = discover_rule_files(
            self.settings.rules.sigma_dirs, (".yml", ".yaml")
        )
        self.sigma_mapper = SigmaFieldMapper(
            overrides=self.settings.sigma_mapping.overrides,
            auto_discover=self.settings.sigma_mapping.auto_discover,
        )
        sigma_engine = SigmaEngine(
            mode=self.settings.rules.sigma_mode,
            mapper=self.sigma_mapper,
        )
        for f in sigma_files:
            cached = self._cache.get(str(f), config_hash)
            if cached is not None:
                self.registry.register("SIGMA_MEMORY", cached)
                continue
            compiled = sigma_engine.compile(f)
            self._cache.set(str(f), config_hash, compiled)
            self.registry.register("SIGMA_MEMORY", compiled)

        # DSL
        dsl_files = discover_rule_files(
            self.settings.rules.dsl_dirs, (".json", ".yaml", ".yml")
        )
        dsl_engine = DslEngine()
        for f in dsl_files:
            compiled = dsl_engine.compile(f.read_text(encoding="utf-8"))
            self.registry.register("DSL", compiled)

        # Python
        py_files = discover_rule_files(
            self.settings.rules.python_dirs, (".py",)
        )
        py_engine = PythonEngine()
        for f in py_files:
            compiled = py_engine.compile(str(f))
            self.registry.register("PYTHON", compiled)

    def _rule_config_hash(self) -> str:
        cfg = {
            "yara_dirs": self.settings.rules.yara_dirs,
            "sigma_dirs": self.settings.rules.sigma_dirs,
            "sigma_mode": self.settings.rules.sigma_mode,
            "dsl_dirs": self.settings.rules.dsl_dirs,
            "python_dirs": self.settings.rules.python_dirs,
            "sigma_mapping": self.settings.sigma_mapping.model_dump(),
        }
        return self._cache.config_hash(cfg)

    async def load_iocs(self) -> None:
        """Load IOCs and build the matcher."""

        iocs: list[Any] = []
        # Directory scan (csv/json/stix)
        if self.settings.iocs.dirs:
            iocs.extend(IOCLoader.load_directory(self.settings.iocs.dirs[0]))
        # Explicit files
        for f in self.settings.iocs.csv_files:
            iocs.extend(IOCLoader.load_csv(f))
        for f in self.settings.iocs.misp_files:
            iocs.extend(IOCLoader.load_misp_json(f))
        for f in self.settings.iocs.stix_files:
            iocs.extend(IOCLoader.load_stix2(f))
        self.ioc_matcher = IOCMatcher(iocs)

    async def setup_output(self) -> None:
        """Instantiate output handlers from configuration."""

        self.output_handlers = []
        for h in self.settings.output.handlers:
            if h.type == "jsonl":
                self.output_handlers.append(JSONLHandler(h.path or "results.jsonl"))
            elif h.type == "sarif":
                self.output_handlers.append(SARIFHandler(h.path or "results.sarif"))
            elif h.type == "console":
                self.output_handlers.append(ConsoleHandler(level=h.level))
            elif h.type == "table":
                # Requires an active DB connection
                if self.database is None or self.connection is None:
                    continue
                self.output_handlers.append(
                    TableHandler(
                        self.database,
                        self.connection,
                        scan_id=self.checkpoint.scan_id if self.checkpoint else None,
                    )
                )
            else:
                raise VindexError(f"Unknown output handler type: {h.type}")

        # Initialize async-capable handlers
        for h in self.output_handlers:
            init = getattr(h, "initialize", None)
            if init is not None:
                await init()

    # -- table discovery ----------------------------------------------------

    async def discover_tables(self) -> list[TableSpec]:
        """Discover and filter tables to scan."""

        if self.database is None or self.connection is None:
            raise DatabaseError("Not connected to a database")

        patterns = self.settings.scan.tables
        exclude = self.settings.scan.exclude_tables
        specs: list[TableSpec] = []

        # Expand schema.* patterns
        tables_to_scan: list[tuple[str, str | None]] = []
        if "*" in patterns:
            all_tables = await self.database.list_tables(self.connection, None)
            for t in all_tables:
                tables_to_scan.append((t, None))
        else:
            for p in patterns:
                if "." in p:
                    schema, table = p.split(".", 1)
                    tables_to_scan.append((table, schema))
                else:
                    tables_to_scan.append((p, None))

        for table_name, schema in tables_to_scan:
            if any(self._match_glob(table_name, pat) for pat in exclude):
                continue
            columns = await self.database.get_columns(
                self.connection, table_name, schema
            )
            row_count = await self.database.estimate_row_count(
                self.connection, table_name, schema
            )
            specs.append(
                TableSpec(
                    name=table_name,
                    schema=schema,
                    columns=columns,
                    row_count=row_count,
                )
            )
        return specs

    @staticmethod
    def _match_glob(name: str, pattern: str) -> bool:
        import fnmatch

        return fnmatch.fnmatch(name, pattern)

    # -- per-table scan ------------------------------------------------------

    async def scan_table(self, spec: TableSpec) -> ScanResult:
        """Scan a single table end-to-end."""

        result = ScanResult(
            table=spec.name,
            schema=spec.schema,
            rows_scanned=0,
        )

        if self.database is None or self.connection is None:
            result.errors.append("Not connected to a database")
            return result
        if self.registry is None:
            result.errors.append("Rules not loaded")
            return result

        # Resolve checkpoint if resuming
        ckpt = None
        if self.settings.scan.resume and self.checkpoint is not None:
            ckpt = self.checkpoint.get(spec.name, spec.schema)

        # Identify scannable columns per engine
        yara_cols: list[str] = []
        dsl_cols: list[str] = []
        python_cols: list[str] = []
        text_cols: list[str] = []
        sigma_cols: list[str] = []

        for engine in self.registry.engines():
            # Find compiled rules for this engine
            compiled_rules = self.registry.get(engine)
            if not compiled_rules:
                continue
            # Use the first compiled rule to discover applicable columns
            # (columns are rule-independent for engine-level gating)
            if engine == "YARA":
                # YaraEngine instance not kept; use generic applicable columns
                yara_cols = [
                    c.name
                    for c in spec.columns
                    if c.generic_type in ("BINARY", "TEXT", "JSON")
                ]
            elif engine == "DSL":
                dsl_cols = [c.name for c in spec.columns]
            elif engine == "PYTHON":
                python_cols = [c.name for c in spec.columns]
            elif engine in ("SIGMA_MEMORY", "SIGMA_SQL"):
                sigma_cols = [c.name for c in spec.columns]
            text_cols = [
                c.name
                for c in spec.columns
                if c.generic_type in ("TEXT", "JSON")
            ]

        offset = ckpt["last_offset"] if ckpt else 0
        last_pk = ckpt["last_pk"] if ckpt else None
        rows_processed = ckpt["rows_processed"] if ckpt else 0

        batch_size = self.settings.scan.batch_size
        scan_id = self.checkpoint.scan_id if self.checkpoint else "adhoc"

        try:
            async for batch in self.database.stream_table(
                self.connection,
                spec.name,
                batch_size,
                columns=None,
                schema=spec.schema,
                checkpoint=ckpt,
            ):
                # Sigma SQL push-down: filter at DB level when applicable.
                # (stream_table already fetched the batch; SQL filter would
                #  modify the query. Here we apply in-memory for Sigma SQL
                #  rules that were not pushed down.)
                batch_matches: list[RuleMatch] = []

                # YARA on binary columns
                yara_rules = self.registry.get("YARA")
                if yara_rules and yara_cols:
                    yara_engine = YaraEngine(
                        max_blob_size=self.settings.scan.yara_max_blob_size,
                        chunk_size=self.settings.scan.yara_chunk_size,
                    )
                    for compiled in yara_rules:
                        batch_matches.extend(
                            await yara_engine.scan_batch(batch, compiled)
                        )

                # Sigma memory
                sigma_rules = self.registry.get("SIGMA_MEMORY")
                if sigma_rules:
                    sigma_engine = SigmaEngine(
                        mode=self.settings.rules.sigma_mode,
                        mapper=self.sigma_mapper,
                    )
                    for compiled in sigma_rules:
                        batch_matches.extend(
                            await sigma_engine.scan_batch(batch, compiled)
                        )

                # DSL
                dsl_rules = self.registry.get("DSL")
                if dsl_rules:
                    dsl_engine = DslEngine()
                    for compiled in dsl_rules:
                        batch_matches.extend(
                            await dsl_engine.scan_batch(batch, compiled)
                        )

                # Python
                py_rules = self.registry.get("PYTHON")
                if py_rules:
                    py_engine = PythonEngine()
                    for compiled in py_rules:
                        batch_matches.extend(
                            await py_engine.scan_batch(batch, compiled)
                        )

                # IOC
                if self.ioc_matcher is not None and text_cols:
                    for row in batch.rows:
                        batch_matches.extend(
                            self.ioc_matcher.match_row(row, text_cols)
                        )

                # Emit to output handlers
                for match in batch_matches:
                    result.matches.append(match)
                    for h in self.output_handlers:
                        h.write_match(match)

                rows_processed += len(batch.rows)
                result.rows_scanned += len(batch.rows)
                offset += len(batch.rows)
                last_pk = (
                    batch.rows[-1].get("id") if batch.rows else last_pk
                )

                # Checkpoint update
                if self.checkpoint is not None:
                    self.checkpoint.save(
                        spec.name,
                        spec.schema,
                        last_pk,
                        offset,
                        rows_processed,
                    )

                # Per-batch result hook
                result.errors.extend([])
                for h in self.output_handlers:
                    h.write_result(result)

        except Exception as exc:  # pragma: no cover - runtime
            result.errors.append(str(exc))

        return result

    # -- orchestration -------------------------------------------------------

    async def scan(self) -> list[ScanResult]:
        """Run the full scan across all discovered tables."""

        if self.database is None or self.connection is None:
            await self.connect()

        await self.load_rules()
        await self.load_iocs()

        self.checkpoint = CheckpointManager(
            scan_id=self.settings.scan.scan_id
        )
        await self.setup_output()

        specs = await self.discover_tables()

        max_workers = max(1, self.settings.scan.max_workers)
        semaphore = asyncio.Semaphore(max_workers)

        async def _scan_one(spec: TableSpec) -> ScanResult:
            async with semaphore:
                return await self.scan_table(spec)

        results = await asyncio.gather(
            *(_scan_one(s) for s in specs), return_exceptions=True
        )

        scan_results: list[ScanResult] = []
        for r in results:
            if isinstance(r, Exception):
                scan_results.append(
                    ScanResult(table="", schema=None, rows_scanned=0, errors=[str(r)])
                )
            else:
                scan_results.append(r)

        for h in self.output_handlers:
            h.finalize()

        await self.close()
        return scan_results
