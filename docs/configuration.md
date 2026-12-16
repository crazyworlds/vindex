# Configuration — Vindex

Configuration is loaded from a YAML file, with environment variable
interpolation (`${ENV:VAR}`) and CLI overrides.

## Config file location

When no `--config` / `-c` is given, Vindex looks for the global configuration
file at `~/.config/vindex/config.yaml`. When it is absent, built-in defaults
are used. Pass an explicit path with `--config` to override.

## Full reference

```yaml
database:
  uri: "sqlite:///target.db"
  # type: mysql | postgresql | sqlite
  # host: localhost
  # port: 3306
  # username: vindex
  # password: ${ENV:DB_PASSWORD}
  # database: app
  # ssl_ca: /etc/ssl/ca.pem
  # ssl_cert: /etc/ssl/client.pem
  # ssl_key: /etc/ssl/client.key
  # ssl_mode: verify-full
  # ssl_root_cert: /etc/ssl/root.pem
  # unix_socket: /var/run/mysqld/mysqld.sock
  # connect_timeout: 10
  # charset: utf8mb4
  # extra_params: {}

scan:
  tables: ["*"]
  exclude_tables: ["tmp_*"]
  batch_size: 10000
  max_workers: null         # auto: min(8, cpu_count); set an int to override
  use_processes: true       # worker processes for CPU-heavy log Sigma matching
  resume: false
  scan_id: null
  yara_max_blob_size: 67108864
  yara_chunk_size: 1048576

rules:
  yara_dirs: ["rules/external/yara", "rules/external/extra/yara"]
  yara_db_dirs: []          # YARA on database cells (empty: packs cover the DB)
  yara_exclude: ["**/utils/**", "**/deprecated/**", "**/includes/**", "**/index*.yar"]
  sigma_dirs: ["rules/external/sigma", "rules/external/extra/sigma"]
  sigma_mode: "sql"
  dsl_dirs: []
  python_dirs: []
  cache_dir: "~/.cache/vindex/rules"

iocs:
  dirs: ["rules/external/iocs"]
  misp_files: ["rules/external/iocs/misp_export.json"]
  stix_files: ["rules/external/iocs/stix_bundle.json"]
  csv_files: ["rules/external/iocs/hashes.csv", "rules/external/iocs/ips.csv"]

output:
  handlers:
    - type: jsonl
      path: "results/scan.jsonl"
    - type: sarif
      path: "results/scan.sarif"
    - type: console
      level: "info"

sigma_mapping:
  auto_discover: true
  overrides: {}

pseudonymization:
  enabled: false
  ai_output: true
  ai_suffix: ".ai"
  mapping_dir: "~/.cache/vindex/pseudonymization"
  preserve_fields:
    - "timestamp"
    - "hash_md5"
    - "hash_sha256"
    - "hash_sha1"
    - "rule_id"
    - "rule_type"
    - "severity"
    - "tags"
  custom_types: []

logging:
  level: "INFO"
  format: "json"
```

## Sections

| Section | Purpose |
|---------|---------|
| `database` | Connection URI and/or structured settings (SQLite, MySQL, PostgreSQL) |
| `scan` | Enabled modules (`sql`, `files`, `logs`), table selection, batching, parallelism, YARA limits |
| `files` | File paths, excludes, size limit, YARA dirs, IOC/hash matching |
| `logs` | Log paths, line format, Sigma dirs, line length, IOC matching |
| `rules` | Rule directories per engine, `sigma_mode` (`memory`\|`sql`\|`auto`), cache dir |
| `iocs` | IOC sources: directories, MISP, STIX2, CSV |
| `update` | Base rule URLs, extra Sigma/YARA/IOC sources, IOC feeds |
| `scenarios` | Read-only SQL hunts for cross-table correlation (bundled + inline) |
| `output` | Enabled output handlers (jsonl, csv, sarif, console, table, html) |
| `sigma_mapping` | Sigma field → column overrides and auto-discovery |
| `pseudonymization` | Reversible, semantic pseudonymization for AI-safe reports (dual `.ai.*` output) |
| `logging` | Log level and format |

CLI flags override config values where applicable.

## Configuration layers and environment

Settings are resolved in this order, each layer overriding the previous one:

1. built-in defaults in `vindex/config.py`
2. `VINDEX_*` environment variables and a `.env` file in the working directory
3. the YAML file passed with `--config`
4. CLI flags

Any top-level section can be overridden with a `VINDEX_`-prefixed variable
(for example `VINDEX_LOG_LEVEL=DEBUG`).

### `${ENV:VAR}` interpolation

`${ENV:VAR}` placeholders anywhere in the YAML file are expanded from the
environment before validation. A missing variable resolves to an empty string,
so optional credentials never break loading. This keeps secrets out of the
file:

```yaml
database:
  uri: "postgresql://vindex:${ENV:DB_PASSWORD}@db.internal/app"
```

The free abuse.ch Auth-Key used by the `urlhaus` and `threatfox` feeds is read
from `ABUSECH_AUTH_KEY` (or `--abusech-key`).

## Output handlers

`output.handlers` lists one or more writers; the same match is sent to all of
them.

```yaml
output:
  handlers:
    - type: jsonl
      path: "results/scan.jsonl"
    - type: csv
      path: "results/scan.csv"       # complete, streamed one row per finding
    - type: sarif
      path: "results/scan.sarif"
    - type: console
      level: "info"            # info | debug | ...
    - type: html
      path: "results/scan.html"
      max_findings: 2000       # cap rendered findings (most severe); 0 = all
    - type: table              # SQLite only; needs a database connection
      database_uri: "sqlite:///results.db"
      table: "scan_results"
```

| Field | Applies to | Meaning |
|-------|------------|---------|
| `type` | all | `jsonl` \| `csv` \| `sarif` \| `console` \| `table` \| `html` |
| `path` | jsonl, csv, sarif, html | Output file path (created with parent directories) |
| `level` | console | Console verbosity |
| `max_findings` | html | Cap rendered findings (most severe kept); `0` = unlimited (default 2000) |
| `database_uri` | table | SQLite target database for results |
| `table` | table | Results table name (default `scan_results`) |

The `table` handler writes `id`, `scan_id`, `rule_id`, `rule_type`,
`rule_name`, `severity`, `tags`, `matched_data`, `row_pk`, `table_name`,
`timestamp` and `source` columns, and uses its own connection so it never
shares the worker pool's connection.

## Modules

`scan.modules` selects what runs. The default is `["sql"]`; combine freely:

```yaml
scan:
  modules: ["files"]          # files only, no database needed
  # modules: ["logs"]
  # modules: ["sql", "files", "logs"]

files:
  paths: ["/var/www", "/opt/app"]
  exclude: ["**/.git/**", "**/node_modules/**"]
  max_file_size: 67108864
  follow_symlinks: false
  ioc_matching: true
  hash_matching: true
  yara_fast: false            # true = faster, no string offsets in findings
  yara_timeout: 0             # seconds per file, 0 = no limit

logs:
  paths: ["/var/log/nginx/*.log", "/var/log/apache2/*.log*"]
  format: auto                # auto | apache | nginx | json | syslog | kv | raw
  sigma_dirs: ["rules/internal/web-logs"]
  max_line_length: 65536
  ioc_matching: true
```

Files are checked with YARA (the `yara-python` dependency is installed by default), sha256/sha1/md5,
filename and text IOCs. Logs are parsed line by line: Apache/Nginx combined,
JSON, syslog, `key=value` or raw. The parser exposes common Sigma field aliases
(`c-ip`, `cs-method`, `cs-uri-stem`, `sc-status`, `cs-user-agent`) and the
original line, so keyword and field rules both work. IOC matching runs on every
line and on the parsed `user_agent` field, so IP/CIDR and known malicious
user-agent indicators are both detected. Use `--files` / `--logs` on the command line to add paths and enable the
module without editing the configuration.

Two filters keep large log sets manageable:

- **Field gating.** A rule that only reads named fields (for example
  `Image|endswith`) is evaluated only when the line provides at least one of
  those fields. A missing field never matches an empty literal, so a rule such
  as `c-useragent: ''` does not fire on every line that has no user agent.
- **Log-source filtering.** Keyword and negation-only rules can match any text.
  They run only when their Sigma `logsource` matches the parsed format: web
  rules for Apache/Nginx/JSON/raw logs (`product: web`, `service: access-log`,
  `category: webserver`, `proxy`) and Linux rules for syslog. Rules without a
  `logsource` (the curated `rules/internal/web-logs` pack) always run.

With `use_processes: true` the files are scanned by worker processes, which is
what makes the full SigmaHQ set practical on multi-million-line logs. Keep
`sigma_dirs` limited to `rules/internal/web-logs` for a fast web-log profile,
and add the external Sigma sets when full coverage is needed.

## Database authentication

A target can be expressed as a URI, as structured fields, or both. Explicit
fields override the URI, which lets a URI provide the host while the password
comes from the environment.

### MySQL / MariaDB

```yaml
database:
  type: mysql
  host: db.internal
  port: 3306
  username: vindex
  password: ${ENV:DB_PASSWORD}
  database: app
  charset: utf8mb4
  connect_timeout: 10
  ssl_ca: /etc/ssl/mysql-ca.pem
  # ssl_cert: /etc/ssl/client.pem
  # ssl_key: /etc/ssl/client.key
  # unix_socket: /var/run/mysqld/mysqld.sock
  # extra_params:
  #   auth_plugin: mysql_native_password
```

Authentication plugins (`caching_sha2_password`, `mysql_native_password`) are
negotiated by the driver; `auth_plugin` only forces one explicitly.

### PostgreSQL

```yaml
database:
  type: postgresql
  host: pg.internal
  port: 5432
  username: vindex
  password: ${ENV:DB_PASSWORD}
  database: app
  ssl_mode: verify-full          # disable|allow|prefer|require|verify-ca|verify-full
  ssl_root_cert: /etc/ssl/root.pem
  # ssl_cert: /etc/ssl/client.pem
  # ssl_key: /etc/ssl/client.key
  # unix_socket: /var/run/postgresql
  # extra_params:
  #   passfile: ~/.pgpass
```

Supported mechanisms depend on the server's `pg_hba.conf`: SCRAM-SHA-256,
MD5, password and peer/trust over Unix sockets all work through the same
options. Credentials are percent-encoded when building the libpq DSN, so
passwords containing `@`, `:` or `/` are safe.

### SQLite

```yaml
database:
  uri: "sqlite:///relative.db"    # relative
  # uri: "sqlite:////var/lib/app.db"  # absolute
```

`sqlite:///` follows SQLAlchemy conventions: three slashes mean a relative
path, four an absolute one.

## Update sources

`vindex update --only all` reads the `update` section (the same settings are used by
`vindex update --only …`):

```yaml
update:
  sigma_dest: rules/external/sigma
  yara_dest: rules/external/yara
  extra_rules_dir: rules/external/extra
  ioc_dir: rules/external/iocs
  feeds: [tweetfeed, c2intel-domains, et-compromised, openphish]
  # The standard public set (signature-base YARA and C2 IOCs, Trellix YARA,
  # ESET YARA, Citizen Lab YARA, bartblaze YARA, Blocklist Project ransomware,
  # Tor exit nodes, mthcht awesome-lists) is installed unless disabled.
  standard_sources: true
  # Persistent install directory for rules and IOCs (~/.local/vindex by
  # default). `vindex update` installs the official YARA/Sigma rule sets, the
  # extra sources, the IOC feeds and the bundled internal rule packs here by
  # default (`--no-persistent` restores the legacy repo-local behavior), so
  # `vindex scan` picks them up without re-downloading on every run.
  persistent_dir: ~/.local/vindex
  # Propose a re-download at scan startup when the persistent install is older
  # than this many days (default: 7, one week).
  freshness_days: 7
  # User sources are appended; a same-name entry overrides the standard one.
  sources:
    - name: signature-base
      kind: yara           # auto | sigma | yara | ioc
      url: https://github.com/Neo23x0/signature-base/archive/refs/heads/master.zip
      include: ["yara/*.yar", "yara/**/*.yar"]   # fnmatch on archive paths
    - name: signature-base-c2
      kind: ioc
      url: https://raw.githubusercontent.com/Neo23x0/signature-base/master/iocs/c2-iocs.txt
      parser: mixed        # auto | urls | domains | plain_ip | cidr | mixed | hosts | user_agents | regex_list | csv | csv_first_column | misp | stix
      severity: HIGH
      tags: [apt]
```

* `kind: sigma|yara` accepts an archive (ZIP/TAR) or a single rule file.
  `include` selects files by shell-style glob; by default only rule extensions
  are installed.
* `kind: ioc` downloads text/CSV/JSON and normalises it to
  `type,value,source,tags,severity,meta_json`. `parser: auto` inspects the
  content and picks `urls`, `domains`, `plain_ip`, `cidr`, `mixed` or the
  structured loaders.
* `dest` overrides the install path for one source. `enabled: false` keeps it
  configured but skipped.
* Add the resulting directories to `rules.sigma_dirs`, `rules.yara_dirs` and
  `iocs.dirs` to use them during a scan.

Always check the upstream license before redistributing downloaded rules.

## Scenarios

`scenarios` runs read-only SQL hunts after the table scan. Each scenario maps
`{alias}` placeholders to table-name suffixes, so the same rule works with any
CMS prefix (`wp_`, `jos_`, `salsta_`, …).

```yaml
scenarios:
  enabled: true
  dirs: ["rules/internal/scenarios"]
  limit: 500
  inline:
    - name: Weak admin email domain
      severity: MEDIUM
      tags: [custom]
      tables:
        users: users
      query: |
        SELECT id, email FROM {users} WHERE email LIKE '%@example.test'
```

`query` applies to every dialect; `mysql`, `postgresql` and `sqlite` override
it per dialect. Only one `SELECT`/`WITH` statement is allowed: comments,
semicolons and write/DDL/file keywords are rejected. `limit` caps returned rows.
Use `vindex scenarios --check` to validate the queries.

## Pseudonymization for AI analysis

`pseudonymization` adds **output-only, reversible** pseudonymization so a scan
report can be safely submitted to an LLM (false-positive reduction, attack
pattern detection, correlation) without disclosing customer PII. Detection still
runs on real data, so there are no false negatives; only the emitted report is
transformed. Disabled by default — current behavior is unchanged.

```yaml
pseudonymization:
  enabled: false
  ai_output: true
  ai_suffix: ".ai"
  mapping_dir: "~/.cache/vindex/pseudonymization"
  preserve_fields:
    - "timestamp"
    - "hash_md5"
    - "hash_sha256"
    - "hash_sha1"
    - "rule_id"
    - "rule_type"
    - "severity"
    - "tags"
  custom_types: []
```

When enabled, file-based handlers (jsonl, csv, sarif, html) produce **dual output**:
a clear report for internal DFIR use and a pseudonymized `*.ai.*` twin for the
LLM. Stream handlers (console, table) emit only the pseudonymized view. The
HTML `.ai.*` report carries a 🔒 badge.

Pseudonyms are **semantic and format-preserving** (emails look like emails,
private IPs stay in RFC1918 space, credit cards stay Luhn-valid) and
**deterministic within a scan** — the same original value always maps to the
same token. Each scan writes a SQLite mapping DB
(`{scan_id}_pseudo.db`) under `mapping_dir`; this file is the sensitive reversal
key and must be protected like the clear report.

### Custom types

`custom_types` adds user-defined, unambiguous types. `pattern` is a regex and
`generator` is a `"module:function"` import path resolved lazily; if it cannot
be imported, a deterministic `custom_<name>_<hash>` token is used instead.

```yaml
pseudonymization:
  custom_types:
    - name: "matricola_dipendente"
      pattern: "^MAT-\\d{6}$"
      generator: "vindex.pseudo.custom:matricola_generator"
```

### CLI

```bash
# Enable pseudonymization + dual .ai.* output for a scan
vindex scan --config config.yaml --ai-report
vindex scan --config config.yaml --ai-report --ai-suffix ".llm"

# Restore originals in an LLM response using the scan's mapping DB
vindex ai-decode \
  --mapping ~/.cache/vindex/pseudonymization/scan_20261115_143207_pseudo.db \
  --input llm_response.json \
  --output decoded_response.json
```

`ai-decode` accepts JSON, JSONL or plain text and restores exact tokens first,
then (by default) tolerates LLM-mutated tokens (casing/punctuation drift) with
`--fuzzy`; unknown tokens are left as-is.
