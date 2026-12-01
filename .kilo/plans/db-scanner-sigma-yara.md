# Vindex — Database Scanner with Sigma/YARA/IOC Support

## Overview
Portable CLI tool (Python) to scan database contents against Sigma rules, YARA rules, custom DSL rules, Python callables, and IOCs. Supports MySQL, PostgreSQL, SQLite with extensible database abstraction layer.

**Name origin:** *Vindex* (Latin) — In archaic Roman law (*legis actio per manus iniectionem*), the *vindex* is not a passive figure: they physically intervene to stop forced execution (*manum depellere*), contest the claim, and personally assume the burden of procedural verification, even accepting the risk of *litis contestatio*. Transposed to Incident Response/DFIR: when a database or web server is under suspicion of compromise, **Vindex** is the tool that intervenes before "condemning" or wiping the environment, inspecting the evidence (tables, files, logs) with objective rules (YARA, Sigma) to separate the legitimate from the illicit.

## Architecture

```
vindex/
├── src/vindex/
│   ├── __init__.py
│   ├── cli.py                 # Typer CLI entrypoint (command: vindex)
│   ├── config.py              # Pydantic settings (YAML + env + URI)
│   ├── core/
│   │   ├── scanner.py         # Main orchestration
│   │   ├── models.py          # Core dataclasses (Match, Rule, IOC, TableSpec)
│   │   └── exceptions.py
│   ├── db/
│   │   ├── __init__.py
│   │   ├── base.py            # AbstractDatabase, AbstractConnection
│   │   ├── mysql.py           # MySQL implementation (asyncmy/PyMySQL)
│   │   ├── postgresql.py      # PostgreSQL implementation (asyncpg)
│   │   ├── sqlite.py          # SQLite implementation (aiosqlite)
│   │   ├── factory.py         # DatabaseFactory for URI/config-based creation
│   │   └── introspection.py   # Schema discovery, column type detection
│   ├── rules/
│   │   ├── __init__.py
│   │   ├── base.py            # AbstractRuleEngine, RuleMatch
│   │   ├── yara_engine.py     # YARA compilation + scanning (yara-python)
│   │   ├── sigma_engine.py    # Sigma→SQL translation + in-memory (sigma-py)
│   │   ├── dsl_engine.py      # Custom DSL (JSON/YAML → predicate functions)
│   │   ├── python_engine.py   # Python callable rules (dynamic import)
│   │   ├── registry.py        # RuleRegistry: load, compile, cache, invalidate
│   │   └── compiler_cache.py  # Disk cache for compiled rules (joblib/pickle)
│   ├── ioc/
│   │   ├── __init__.py
│   │   ├── loader.py          # IOCLoader: MISP JSON, STIX2, CSV
│   │   ├── models.py          # IOCTypes: hash, ip, domain, filename, url, email, etc.
│   │   └── matcher.py         # IOCMatcher: fast lookup (AHOCORASICK/trie for strings)
│   ├── output/
│   │   ├── __init__.py
│   │   ├── base.py            # AbstractOutputHandler
│   │   ├── jsonl.py           # JSONL streaming
│   │   ├── sarif.py           # SARIF 2.1.0 export
│   │   ├── table.py           # Write to DB results table
│   │   └── console.py         # Rich/structured console logging
│   ├── checkpoint/
│   │   ├── __init__.py
│   │   ├── store.py           # SQLite checkpoint store (table, last_pk, offset)
│   │   └── manager.py         # CheckpointManager: save/resume logic
│   └── utils/
│       ├── __init__.py
│       ├── batching.py        # BatchIterator, RowBatch
│       ├── parallel.py        # WorkerPool (process/thread), per-table parallelism
│       └── mapping.py         # Sigma field → DB column auto-mapping
├── tests/
│   ├── unit/
│   ├── integration/
│   └── fixtures/
├── rules/                     # Example rule directories
│   ├── yara/
│   ├── sigma/
│   ├── dsl/
│   └── python/
├── iocs/                      # Example IOC directories
├── config.example.yaml
├── pyproject.toml
├── README.md                  # Includes Vindex origin story
└── Dockerfile
```

## Core Abstractions

### Database Layer (`db/base.py`)
```python
class AbstractDatabase(ABC):
    @abstractmethod
    async def connect(self, config: DBConfig) -> AbstractConnection: ...
    @abstractmethod
    async def list_tables(self, conn: AbstractConnection, schema: str | None) -> list[str]: ...
    @abstractmethod
    async def get_columns(self, conn: AbstractConnection, table: str, schema: str | None) -> list[ColumnInfo]: ...
    @abstractmethod
    async def stream_table(self, conn: AbstractConnection, table: str, 
                           batch_size: int, checkpoint: Checkpoint | None,
                           columns: list[str] | None) -> AsyncIterator[RowBatch]: ...
    @abstractmethod
    async def estimate_row_count(self, conn: AbstractConnection, table: str, schema: str | None) -> int: ...

class ColumnInfo:
    name: str
    type: str              # vendor-specific
    generic_type: GenericType  # TEXT, BINARY, NUMERIC, TEMPORAL, BOOLEAN, JSON, OTHER
    is_nullable: bool
    is_primary_key: bool
```

**Implementations:**
- `MySQLDatabase` - asyncmy (preferred) or PyMySQL fallback
- `PostgreSQLDatabase` - asyncpg
- `SQLiteDatabase` - aiosqlite

### Rule Engine Layer (`rules/base.py`)
```python
class RuleMatch:
    rule_id: str
    rule_type: RuleType      # YARA, SIGMA_SQL, SIGMA_MEMORY, DSL, PYTHON, IOC
    rule_name: str
    severity: Severity       # INFO, LOW, MEDIUM, HIGH, CRITICAL
    tags: list[str]
    meta: dict
    matched_data: dict       # column -> value that triggered
    row_pk: Any              # primary key value(s)
    table: str
    timestamp: datetime

class AbstractRuleEngine(ABC):
    @abstractmethod
    def compile(self, rule_source: RuleSource) -> CompiledRule: ...
    @abstractmethod
    async def scan_batch(self, batch: RowBatch, compiled: CompiledRule) -> list[RuleMatch]: ...
    @abstractmethod
    def get_applicable_columns(self, columns: list[ColumnInfo]) -> list[str]: ...
```

**Engines:**
1. **YARA** - Compiles `.yar`/`.yara` files recursively; scans BLOB/TEXT/BINARY columns only; rule names prefixed with filename to avoid collisions; streams large BLOBs in 64MB chunks with configurable size limit
2. **Sigma SQL** - Translates Sigma to SQL WHERE clauses; pushes filtering to DB
3. **Sigma Memory** - Uses `sigma-py` to evaluate rules in Python; for complex rules
4. **DSL** - JSON/YAML rules: `{"column": "email", "op": "regex", "value": "@evil\\.com"}`
5. **Python** - Load `.py` files with `def rule(row: dict) -> bool | RuleMatch:` (restricted namespace)
6. **IOC** - Fast multi-pattern matcher (Aho-Corasick) for strings; exact match for hashes/IPs

### IOC Layer (`ioc/loader.py`)
```python
class IOCEntry:
    type: IOCType            # HASH_MD5, HASH_SHA256, IPV4, IPV6, DOMAIN, URL, FILENAME, EMAIL, CIDR, REGEX
    value: str
    source: str              # filename or "misp:/event/123"
    tags: list[str]
    severity: Severity
    meta: dict

class IOCMatcher:
    def __init__(self, iocs: list[IOCEntry]):
        # Build Aho-Corasick for string types, sets for exact-match types
    def match_row(self, row: dict, text_columns: list[str]) -> list[RuleMatch]: ...
```

**Supported formats:**
- MISP JSON (`/events` export)
- STIX2 bundles (indicators)
- CSV: `type,value,source,tags,severity,meta_json`

### Sigma Field Mapping (`utils/mapping.py`)
Auto-discovery with configurable overrides:
```yaml
# config.yaml
sigma_mapping:
  auto_discover: true
  overrides:
    EventID: "audit_logs.event_id"
    Image: "processes.image_path"
    CommandLine: "processes.cmdline"
    TargetFilename: "file_ops.target_path"
```

For Sigma SQL mode: translate Sigma conditions → SQL WHERE using mapped columns.
For Sigma Memory mode: rename row keys to Sigma field names before evaluation.

Sigma rules loaded recursively from directories (flat structure, no special layout required).

### Checkpointing (`checkpoint/store.py`)
SQLite database: `~/.cache/vindex/checkpoints.db`
```sql
CREATE TABLE checkpoints (
    scan_id TEXT,           -- UUID per scan run
    table_name TEXT,
    schema_name TEXT,
    last_pk TEXT,           -- JSON-encoded PK value(s)
    last_offset INTEGER,    -- fallback for tables without PK
    rows_processed INTEGER,
    updated_at TIMESTAMP,
    PRIMARY KEY (scan_id, table_name, schema_name)
);
```
Resume via `--resume --scan-id <uuid>` or `--resume-latest`.

### Rule Caching (`rules/compiler_cache.py`)
Cache directory: `~/.cache/vindex/rules/`
- YARA: serialized compiled rules (`yara_rules.save()`)
- Sigma SQL: parsed AST + generated SQL templates (pickle)
- DSL: compiled predicate functions (pickle)
- Invalidation: compare source file mtime + config hash

### Parallelism (`utils/parallel.py`)
```python
class WorkerPool:
    def __init__(self, max_workers: int, use_processes: bool = False):
        # ProcessPoolExecutor for CPU-bound (YARA, Sigma memory)
        # ThreadPoolExecutor for I/O-bound (DB streaming)
    
    async def map_tables(self, tables: list[TableSpec], scan_fn: Callable) -> AsyncIterator[ScanResult]:
        # Submit each table as independent task
        # Each table streams batches sequentially within its worker
```

### Output Handlers (`output/`)
All handlers implement `AbstractOutputHandler`:
- `JSONLHandler` - One JSON line per match (streaming)
- `SARIFHandler` - Accumulates, writes SARIF at end
- `TableHandler` - INSERT into results table (target or separate DB)
- `ConsoleHandler` - Rich progress + summary

Multiple handlers can run simultaneously via `--output jsonl --output sarif --output table`.

## Configuration (`config.py`)

```yaml
# config.example.yaml
database:
  # Option 1: URI (simple)
  uri: "mysql://user:pass@localhost/db?ssl_ca=/path/ca.pem"
  
  # Option 2: Structured (complex)
  # type: mysql | postgresql | sqlite
  # host: localhost
  # port: 3306
  # username: user
  # password: ${ENV:DB_PASSWORD}  # env var interpolation
  # database: mydb
  # ssl_ca: /path/ca.pem
  # extra_params: {}

scan:
  tables: ["*"]              # or ["schema.table", "other_schema.*"]
  exclude_tables: ["tmp_*"]
  batch_size: 10000
  max_workers: 4
  use_processes: false       # true for CPU-heavy rules
  resume: false
  scan_id: null              # auto-generate if null
  yara_max_blob_size: 67108864   # 64MB, 0 = no limit
  yara_chunk_size: 1048576       # 1MB streaming chunks

rules:
  yara_dirs: ["rules/yara"]
  sigma_dirs: ["rules/sigma"]
  sigma_mode: "sql"          # "sql" | "memory" | "auto"
  dsl_dirs: ["rules/dsl"]
  python_dirs: ["rules/python"]
  cache_dir: "~/.cache/vindex/rules"

iocs:
  dirs: ["iocs"]
  misp_files: ["iocs/misp_export.json"]
  stix_files: ["iocs/stix_bundle.json"]
  csv_files: ["iocs/hashes.csv", "iocs/ips.csv"]

output:
  handlers:
    - type: jsonl
      path: "results/scan_${TIMESTAMP}.jsonl"
    - type: sarif
      path: "results/scan_${TIMESTAMP}.sarif"
    - type: console
      level: "info"
    # - type: table
    #   database_uri: "sqlite:///results.db"
    #   table: "scan_results"

sigma_mapping:
  auto_discover: true
  overrides: {}

logging:
  level: "INFO"
  format: "json"             # "json" | "console"
```

CLI overrides: `--db-uri`, `--tables`, `--batch-size`, `--workers`, `--resume`, `--output`, etc.

## CLI Interface (`cli.py`)

```bash
vindex scan [OPTIONS]

Options:
  -c, --config PATH              Config file (YAML)
  --db-uri URI                   Override database URI
  --tables TABLES                Comma-separated tables (supports schema.*)
  --exclude-tables TABLES        Comma-separated exclusions
  --batch-size INT               Rows per batch (default: 10000)
  --workers INT                  Parallel workers (default: CPU count)
  --processes / --threads        Use processes vs threads
  --resume [SCAN_ID]             Resume from checkpoint
  --list-scans                   List available checkpoints
  --rules-dir PATH               Additional rules directory
  --iocs-dir PATH                Additional IOCs directory
  --output HANDLER[:PATH]        Output handler (jsonl, sarif, console, table)
  --sigma-mode MODE              sigma sql|memory|auto
  --dry-run                      Show plan without scanning
  --verbose / -v                 Increase verbosity
  --quiet / -q                   Suppress non-error output

vindex init-config            # Generate config.example.yaml
vindex test-rules             # Validate rule syntax without scanning
vindex list-tables            # Show discovered tables/columns
```

## Scanning Flow

```
1. Load config (YAML + env + CLI overrides)
2. Initialize Database via Factory
3. Load & compile all rules (with cache)
4. Load IOCs, build matchers
5. Discover tables (filter include/exclude)
6. For each table (parallel):
   a. Get column info, identify scannable columns per engine
   b. Load checkpoint if resume
   c. Stream batches:
      i.  Apply Sigma SQL filters at DB level (if applicable)
      ii. Fetch batch
      iii. Run YARA on binary columns (streamed chunks, size-limited)
      iv. Run Sigma Memory on row dicts
      v. Run DSL rules
      vi. Run Python rules
      vii. Run IOC matcher on text columns
      viii. Emit matches to all output handlers
      ix. Update checkpoint
7. Write final SARIF / summary
8. Print summary stats
```

## Dependencies (`pyproject.toml`)

```toml
[project]
name = "vindex"
version = "0.1.0"
description = "Vindex — Database scanner with Sigma, YARA, and IOC support"
readme = "README.md"
requires-python = ">=3.11"
license = {text = "MIT"}
authors = [{name = "Vindex Contributors"}]
classifiers = [
    "Development Status :: 3 - Alpha",
    "Intended Audience :: Information Technology",
    "License :: OSI Approved :: MIT License",
    "Programming Language :: Python :: 3.11",
    "Programming Language :: Python :: 3.12",
    "Topic :: Security",
    "Topic :: Database",
]
dependencies = [
    "pydantic>=2.7",
    "pydantic-settings>=2.3",
    "pyyaml>=6.0",
    "typer>=0.12",
    "rich>=13.7",
    "asyncmy>=0.2.5",           # MySQL async
    "asyncpg>=0.29",            # PostgreSQL async
    "aiosqlite>=0.19",          # SQLite async
    "yara-python>=4.3",         # YARA
    "sigma-py>=0.1.0",          # Sigma parsing/translation
    "stix2>=3.1",               # STIX2 parsing
    "misp-stix>=1.0",           # MISP to STIX (optional)
    "ahocorasick>=2.1",         # Fast string matching for IOCs
    "joblib>=1.4",              # Rule caching
    "python-dateutil>=2.9",
    "tqdm>=4.66",               # Progress bars
]

[project.optional-dependencies]
dev = [
    "pytest>=8.2",
    "pytest-asyncio>=0.23",
    "pytest-cov>=5.0",
    "testcontainers>=4.8",      # Integration tests
    "ruff>=0.5",
    "mypy>=1.10",
    "pre-commit>=3.7",
]

[project.scripts]
vindex = "vindex.cli:app"

[tool.ruff]
line-length = 100
target-version = "py311"

[tool.mypy]
python_version = "3.11"
warn_return_any = true
warn_unused_configs = true
```

## Testing Strategy

### Unit Tests (`tests/unit/`)
- Mock `AbstractDatabase` for rule engine tests
- Test each rule engine with synthetic rows
- Test IOC matcher with various types
- Test Sigma→SQL translation correctness
- Test DSL parser and Python rule loader
- Test checkpoint store operations
- Test config loading/validation

### Integration Tests (`tests/integration/`)
- Testcontainers: MySQL 8.0, PostgreSQL 16, SQLite
- Real rule files (YARA, Sigma, DSL, Python)
- Real IOC files (MISP, STIX, CSV)
- Full scan flow with checkpoints
- Resume after interruption
- Output format verification (JSONL, SARIF)
- Performance baseline (rows/sec)

### Fixtures (`tests/fixtures/`)
- Sample databases with known malicious content
- Rule sets covering each engine
- IOC sets with matches/non-matches

## Security Considerations
- **Python rules**: Run in restricted namespace (no `os`, `subprocess`, `eval`, `importlib`); document risk
- **YARA rules**: Only scan designated columns; limit max match data size; stream large BLOBs
- **Database credentials**: Never logged; use keyring/env vars
- **SQL injection**: Sigma→SQL uses parameterized queries; DSL uses safe operators
- **Resource limits**: Configurable max batch size, max match payload, timeout per batch, YARA blob size limit

## Future Extensions (Post-MVP Roadmap)

### v0.2 — AV/EDR Integration
- ClamAV daemon integration (clamdscan/streaming)
- Commercial EDR APIs (CrowdStrike, SentinelOne, Defender for Endpoint) via plugin interface
- YARA-X support (Rust-based, faster, WASM-compatible)

### v0.3 — File Scanning
- Scan filesystem paths (recursive, with include/exclude patterns)
- Archive extraction (zip, tar, gz, rar) with depth limits
- MIME type detection for targeted rule application
- Unified scanning: `--target db://... --target fs:///var/www --target log:///var/log`

### v0.4 — Log Scanning (Web Server Compromise Focus)
- Parse common log formats: Apache/Nginx access/error, IIS, PHP-FPM, MySQL slow/audit, SSH auth
- Sigma-native log source support (no translation needed)
- Timeline correlation: DB matches + log matches + file matches
- Web shell detection patterns (eval, base64, preg_replace, webshell filenames)

### v0.5+ — Advanced
- NoSQL support (MongoDB, Elasticsearch)
- Distributed scanning (Dask/Ray integration)
- Web UI / API server for scan management
- Rule testing framework (unit tests for rules)
- ML-based anomaly detection engine
- Cloud provider integrations (RDS, CloudSQL, Aurora)
- Compliance reporting (MITRE ATT&CK mapping from Sigma tags)

## Implementation Order

1. **Core + Config + DB Abstraction** (MySQL, PG, SQLite + introspection)
2. **Rule Engines** (YARA → Sigma SQL → DSL → Python → IOC)
3. **Checkpointing + Caching**
4. **Output Handlers**
5. **CLI + Parallel Orchestration**
6. **Tests + CI**
7. **Documentation + Examples** (README with Vindex origin story)

## Project Location
- **Repository root**: `/appo2/repos/vindex` (renamed from `Pdfir`)
- **Plan file**: `/appo2/repos/vindex/.kilo/plans/db-scanner-sigma-yara.md`

## Resolved Decisions
- ✅ Project name: **Vindex**
- ✅ Databases: MySQL, PostgreSQL, SQLite
- ✅ Sigma: Both SQL translation + in-memory
- ✅ YARA: BLOB/TEXT columns; filename-prefixed rule names; chunked streaming with size limit
- ✅ Deployment: CLI tool (library-friendly), command name `vindex`
- ✅ IOC: MISP + STIX2 + CSV
- ✅ Output: Multiple configurable handlers
- ✅ Scale: Per-table workers + batching
- ✅ Custom rules: DSL + Python (restricted namespace)
- ✅ Auth: URI + structured YAML
- ✅ Resume: Optional flag with SQLite checkpoints
- ✅ Caching: Disk cache with mtime invalidation
- ✅ Sigma mapping: Auto-discovery + overrides
- ✅ Parallelism: Per-table workers
- ✅ Testing: Unit + Testcontainers integration
- ✅ Sigma rules: Recursive flat directory walk
- ✅ Future: AV/EDR, file scanning, log scanning (post-MVP roadmap)