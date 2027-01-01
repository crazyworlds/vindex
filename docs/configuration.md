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
  modules: ["sql"]          # sql | files | logs | evtx
  tables: ["*"]
  exclude_tables: ["tmp_*"]
  batch_size: 10000
  max_workers: null         # auto: min(8, cpu_count); set an int to override
  use_processes: true       # worker processes for CPU-heavy log/EVTX Sigma matching
  resume: false
  scan_id: null
  yara_max_blob_size: 67108864
  yara_chunk_size: 1048576
  yara_engine: "auto"       # auto | yara-python | yara-x
  aggregate_repeats: true
  aggregate_repeat_threshold: 5

files:
  paths: []
  exclude: ["**/.git/**", "**/node_modules/**", "**/__pycache__/**", "**/.venv/**", "**/venv/**"]
  max_file_size: 67108864
  follow_symlinks: false
  hash_matching: true
  yara_fast: false          # true = faster, no string offsets in findings
  yara_timeout: 0           # seconds per file, 0 = no limit

logs:
  paths: []
  exclude: []
  format: auto              # auto | apache | nginx | json | syslog | kv | raw | csv | ...
  # sigma_dirs defaults to the bundled internal web-logs pack
  # (vindex/data/rules/internal/web-logs; persistent: ~/.local/vindex/internal/web-logs).
  # sigma_dirs: ["rules/external/sigma"]   # override to add/replace dirs
  max_line_length: 65536
  csv_delimiter: auto
  csv_quotechar: '"'
  csv_escapechar: null
  csv_skipinitialspace: false
  csv_has_header: true
  csv_columns: []
  csv_encoding: utf-8-sig
  csv_flatten_json: true
  csv_auto_aliases: true
  csv_aliases: {}
  csv_mapping: {}
  http_filter: true         # drop/aggregate unsucceeded web requests (4xx)
  http_failed_statuses: [400, 401, 403, 404, 405, 501]   # 5xx never dropped
  http_repeat_threshold: 5
  sql_injection_critical_bytes: 100000  # successful GET SQLi >= bytes -> CRITICAL
  firewall_filter: true
  firewall_allowed_actions: [allowed, allow, accept, accepted, permit, permitted, pass, passed, success, ok]
  firewall_blocked_actions: [blocked, block, deny, denied, drop, dropped, reject, rejected, discard, discarded, failure, failed, fail]
  firewall_repeat_threshold: 5
  firewall_inbound_repeat_threshold: 15

evtx:
  paths: []
  exclude: []
  extra_sigma_dirs: []
  hayabusa_dirs: ["rules/external/hayabusa"]
  yara_dirs: []
  auto_log_yara: true       # apply LOG_*/EVTX_* rules from rules.yara_dirs to EVTX XML
  max_record_length: 65536
  since: null               # ISO-8601; naive values are read as UTC
  until: null
  external_events: []       # Wazuh/Elastic/Hayabusa timelines for reconciliation

ransomware:
  paths: []                 # trees inspected for ransom notes / encrypted suffixes

custody:
  manifest: true            # write the chain-of-custody manifest + run record
  dir: ""                   # empty means the output directory

timeline:
  enabled: false            # export a Timesketch-compatible timeline CSV
  scope: "all"              # all | matches
  path: ""                  # empty means <output_dir>/scan_<ts>_timeline.csv
  work_dir: ""              # scratch dir for per-worker shards; set at run time

plaso:
  enabled: false            # export the timeline as plaso log2timeline (L2T) CSV
  path: ""                  # empty means <output_dir>/scan_<ts>_plaso.csv

exports:
  paths: []                 # CSV / key=value network-auth exports (informational)
  internal: []              # legacy; prefer network.internal
  timezone: "UTC"           # IANA tz for exports without a numeric offset

rules:
  # Defaults include the bundled internal packs (vindex/data/rules/internal,
  # or ~/.local/vindex/internal in persistent mode); overriding a list replaces
  # the default, so add the bundled paths explicitly if you need them.
  yara_dirs: ["rules/external/yara", "rules/external/extra/yara"]
  yara_db_dirs: []          # YARA on database cells when yara_db_full is false
  yara_db_full: true        # apply the whole yara_dirs set to database cells
  yara_exclude: ["**/utils/**", "**/deprecated/**", "**/includes/**", "**/index*.yar", "**/*_index.yar"]
  sigma_dirs: ["rules/external/sigma", "rules/external/extra/sigma"]
  sigma_mode: "sql"
  dsl_dirs: []
  python_dirs: []           # default: bundled internal database packs
  cache_dir: "~/.cache/vindex/rules"

iocs:
  dirs: ["rules/external/iocs"]
  misp_files: []            # e.g. ["rules/external/iocs/misp_export.json"]
  stix_files: []            # e.g. ["rules/external/iocs/stix_bundle.json"]
  csv_files: []             # e.g. ["rules/external/iocs/hashes.csv", "rules/external/iocs/ips.csv"]
  # Reverse IOCs (allowlist): indicators never reported as IOC findings.
  whitelist: ["10.0.0.5", "domain:corp.example"]   # inline, optional type: prefix
  whitelist_files: []   # CSV (IOC schema), MISP/STIX or plain text (one per line)
  whitelist_dirs: []    # ~/.local/vindex/whitelist is included automatically

network:
  # Client networking context: corporate/NAT/egress ranges that are not RFC1918.
  # Sigma filter selections that exclude local IP ranges (CIDR or textual
  # prefixes such as "CLIENT: 10.") also exclude these ranges, and export
  # anomaly analysis treats them as internal networks.
  internal: []          # e.g. ["203.0.113.0/24"]

suppress:
  # Generic finding suppression (client allowlist/tuning). All configured
  # selectors must match; matching findings are omitted from every output.
  # Selectors: rule (glob on rule name/id), origin (db|files|logs|evtx|...),
  # field, and a value predicate equals/contains/glob/regex/cidr.
  # A value predicate requires field; field alone requires rule or origin.
  - rule: "*DcSync*"
    field: SubjectUserName
    equals: "MSOL_abc123"
    reason: "Entra Connect service account"

output:
  output_dir: "~/.local/vindex/results"   # default report directory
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
  mapping_dir: "~/.local/vindex/pseudonymization"   # legacy mapping dir (compat only)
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

clean:
  quarantine_dir: "~/.local/vindex/quarantine"
  backup_dir: "~/.local/vindex/backups"
  skip_backup: false
  require_confirmation: true
  dry_run: false
  default_action: "quarantine"   # quarantine | delete | restore | ignore
  max_quarantine_size: 1073741824
  quarantine_retention_days: 30

# The `update` and `scenarios` sections are documented in their dedicated
# sections below.
```

## Sections

| Section | Purpose |
|---------|---------|
| `database` | Connection URI and/or structured settings (SQLite, MySQL, PostgreSQL) |
| `scan` | Enabled modules (`sql`, `files`, `logs`, `evtx`), table selection, batching, parallelism, YARA limits/engine, repeat aggregation |
| `files` | File paths, excludes, size limit, IOC/hash matching, YARA fast mode/timeout |
| `logs` | Log paths, line format, Sigma dirs, line length, CSV schema, HTTP/firewall noise filtering, IOC matching |
| `evtx` | EVTX paths, Sigma/Hayabusa dirs, YARA on record XML, time window, reconciliation |
| `ransomware` | Directory trees inspected for ransom notes and encrypted-file suffixes |
| `custody` | Chain-of-custody manifest and run record for scanned input files |
| `timeline` | Chronological Timesketch-compatible event export |
| `plaso` | Timeline export in the plaso log2timeline (L2T) CSV format |
| `exports` | CSV / key=value network-auth exports analysed as informational context |
| `rules` | Rule directories per engine, `sigma_mode` (`memory`\|`sql`\|`auto`), YARA-on-DB scope, cache dir |
| `iocs` | IOC sources: directories, MISP, STIX2, CSV, reverse IOCs (allowlist) |
| `network` | Client internal/NAT CIDRs used by Sigma local-IP filters and export analysis |
| `suppress` | Generic client allowlist/tuning rules applied to findings before output |
| `update` | Base rule URLs, extra Sigma/YARA/IOC sources, IOC feeds, persistent install |
| `scenarios` | Read-only SQL hunts for cross-table correlation (bundled + inline) |
| `output` | Default report directory and enabled output handlers (jsonl, csv, sarif, console, table, html, sqlite) |
| `sigma_mapping` | Sigma field → column overrides and auto-discovery |
| `pseudonymization` | Reversible, semantic pseudonymization for AI-safe reports (dual `.ai.*` output) |
| `logging` | Log level and format |
| `clean` | Eradication and recovery: quarantine directory, backups, retention, default action |

CLI flags override config values where applicable.

## Configuration layers and environment

Settings are resolved in this order, each layer overriding the previous one:

1. built-in defaults in `vindex/config.py`
2. `VINDEX_*` environment variables and a `.env` file in the working directory
3. the YAML file passed with `--config`
4. CLI flags

A top-level section is overridden with a `VINDEX_`-prefixed variable holding a
JSON object (for example `VINDEX_LOGGING='{"level":"DEBUG"}'` or
`VINDEX_SCAN='{"batch_size":5000}'`). Flattened names such as
`VINDEX_LOG_LEVEL` are not supported.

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
    - type: sqlite             # unified output + checkpoint DB
      path: "results/vindex_output.sqlite"
    - type: table              # SQLite only; needs a database connection
      database_uri: "sqlite:///results.db"
      table: "scan_results"
```

| Field | Applies to | Meaning |
|-------|------------|---------|
| `type` | all | `jsonl` \| `csv` \| `sarif` \| `console` \| `table` \| `html` \| `sqlite` |
| `path` | jsonl, csv, sarif, html, sqlite | Output file path (created with parent directories) |
| `level` | console | Console verbosity |
| `max_findings` | html | Cap rendered findings (most severe kept); `0` = unlimited (default 2000) |
| `database_uri` | table | SQLite target database for results |
| `table` | table | Results table name (default `scan_results`) |

`output.output_dir` sets the directory used for report files when a handler has
no explicit `path`; it defaults to `~/.local/vindex/results` and is expanded
with `~`. Handlers configured with an explicit `path` are unaffected. When
`output.handlers` is empty, a scan writes
`<output_dir>/scan_<timestamp>.{html,jsonl,csv}` there (and adds a `sqlite`
handler automatically).

The `table` handler writes `id`, `scan_id`, `rule_id`, `rule_type`,
`rule_name`, `severity`, `tags`, `matched_data`, `row_pk`, `table_name`,
`timestamp` and `source` columns, and uses its own connection so it never
shares the worker pool's connection.

The `sqlite` handler writes findings, IOCs, timeline events, checkpoints and
file-cache rows to a single shared SQLite database partitioned by `scan_id`
(WAL mode). It is added automatically with
`~/.local/vindex/vindex_output.sqlite` when the configured handlers do not
include `sqlite`, so every scan is recorded even with file-only outputs.
`scan_results` stores the per-result coverage and performance telemetry
(rows/bytes/files scanned, durations, error counts) so reports regenerated
from the DB keep the same Scan coverage & performance section as the live
scan HTML. `vindex report`, `vindex ai` and `vindex scans` read from this database. Each scan row
records `app_version` (release version, for provenance only), `engine_version`
and `rules_version`. `engine_version` is an automatic fingerprint of the
scanning engine sources, the parsing/matching library versions and the cache
payload format — it is independent of the application release version, so
upgrading for CLI/report changes does not invalidate the cache while changing
detection or parsing code does. `rules_version` is a content fingerprint of the
active rule files, IOC corpus and module settings. Per-file results are cached
in `file_scans` keyed by module, file path, SHA-256, `engine_version` and
`rules_version`, so a later scan with unchanged content and rules reuses the
previous findings instead of rescanning the file (cached matches carry
`meta.reused_from_scan`). The database schema version is stored in
`PRAGMA user_version` and in the `schema_migrations` admin table
(`version`, `description`, `app_version`, `applied_at`), so each migration can
see exactly which schema version it is starting from. The version is verified
every time the database is opened: older schemas are migrated step by step
before any read/write and verified afterwards, while a database created by a
newer vindex version is rejected instead of being modified.

## Modules

`scan.modules` selects what runs. The default is `["sql"]`; combine freely:

```yaml
scan:
  modules: ["files"]          # files only, no database needed
  # modules: ["logs"]
  # modules: ["evtx"]
  # modules: ["sql", "files", "logs", "evtx"]

files:
  paths: ["/var/www", "/opt/app"]
  exclude: ["**/.git/**", "**/node_modules/**"]
  max_file_size: 67108864
  follow_symlinks: false
  hash_matching: true
  yara_fast: false            # true = faster, no string offsets in findings
  yara_timeout: 0             # seconds per file, 0 = no limit

logs:
  paths: ["/var/log/nginx/*.log", "/var/log/apache2/*.log*"]
  format: auto                # auto | apache | nginx | json | syslog | kv | raw | csv | audit | mail | firewall | dhcp | dns | web_error | nginx_error | samba | postgres | mysql | clamav | dpkg | pylog | dnsmasq | haproxy | openvpn | squid | cups_access | cups_error | apt | app | vpcflow | aws_alb | zeek | xorg | alternatives | cisco_asa | pfsense | paloalto
  # sigma_dirs defaults to the bundled web-logs pack
  # (persistent mode: ~/.local/vindex/internal/web-logs); override to add/replace.
  max_line_length: 65536
  csv_delimiter: auto         # auto | "," | ";" | "\t" | "|"
  csv_quotechar: '"'
  csv_escapechar: null
  csv_skipinitialspace: false
  csv_has_header: true
  csv_columns: []             # explicit column names (overrides header/headerless)
  csv_encoding: utf-8-sig
  csv_flatten_json: true
  csv_auto_aliases: true      # built-in leaf/canonical aliases; false = raw fields
  csv_aliases: {}             # canonical -> source names, e.g. {src_ip: [saddr]}
  csv_mapping: {}             # header -> canonical field, e.g. {srcip: src_ip}
  http_filter: true           # drop/aggregate unsucceeded web requests (see below)
  http_failed_statuses: [400, 401, 403, 404, 405, 501]  # 5xx is never dropped
  http_repeat_threshold: 5    # min repeated failed requests to emit an aggregate
  sql_injection_critical_bytes: 100000  # successful GET SQLi body >= bytes -> CRITICAL
  firewall_filter: true       # direction-aware IOC firewall handling (outbound vs inbound)
  firewall_allowed_actions: [allowed, allow, accept, accepted, permit, permitted, pass, passed, success, ok]
  firewall_blocked_actions: [blocked, block, deny, denied, drop, dropped, reject, rejected, discard, discarded, failure, failed, fail]
  firewall_repeat_threshold: 5  # generic blocked-IOC repeat threshold
  firewall_inbound_repeat_threshold: 15  # min inbound external-IOC hits before it is a finding

evtx:
  paths: ["/evidence/*.evtx"]
  exclude: []
  extra_sigma_dirs: []        # added to rules.sigma_dirs for EVTX only
  hayabusa_dirs: ["rules/external/hayabusa"]  # curated Hayabusa-rules trees
  yara_dirs: []               # opt-in YARA rules on each record's XML bytes (default off)
  auto_log_yara: true         # apply LOG_*/EVTX_* rules from rules.yara_dirs
  max_record_length: 65536
  since: null                 # ISO-8601 lower bound (naive = UTC)
  until: null                 # ISO-8601 upper bound (naive = UTC)
  external_events: []         # Wazuh/Elastic/Hayabusa timelines for reconciliation
```

Files are checked with YARA (both `yara-python` and `yara-x` are installed by default; `scan.yara_engine: auto` uses the hybrid engine), sha256/sha1/md5,
filename and text IOCs. ZIP/JAR/OOXML members are also scanned in memory with
bounded depth/size (see `docs/rules.md`). Logs are parsed line by line: Apache/Nginx combined and
error logs, JSON/JSONL (nested objects also expose dotted fields such as
`alert.signature` or `userIdentity.type`), BSD/ISO-8601/RFC 5424 syslog,
`key=value`, CSV/TSV, Linux audit, SSH/sudo/PAM/cron (structured auth fields),
Squid, HAProxy, dnsmasq, OpenVPN, Samba, PostgreSQL, MySQL, ClamAV, CUPS, apt/dpkg,
Xorg, AWS ALB/VPC Flow, Zeek TSV, and firewall logs from iptables/UFW, Cisco ASA,
pfSense/OPNsense filterlog, Palo Alto PAN-OS and FortiGate/Check Point/Sophos
key=value syslog. The parser exposes common Sigma field aliases
(`c-ip`, `cs-method`, `cs-uri-stem`, `sc-status`, `cs-user-agent`) and the
original line, so keyword and field rules both work.

CSV logs are parsed automatically from `.csv`/`.tsv` (and `.gz`) files in
`format: auto`, or forced with `format: csv`. UTF-7 encoded exports (for
example EvtxECmd files starting with the escaped BOM `+//3//f/9-`) are decoded
automatically when `csv_encoding` is left at its UTF-8 default, so quoted JSON
payloads and their EventData fields are recovered. With `csv_auto_aliases:
true` (default) dotted headers also expose their last segment (e.g.
`_source.data.win.system.eventID → eventID`), JSON objects inside cells are
flattened — including EvtxECmd `EventData.Data` name/value arrays — and
timeline columns such as `Details`/`ExtraFieldInfo` (`Key: Value ¦ ...`) are
expanded into fields, and common firewall/EDR columns receive canonical aliases
(`srcip → src_ip`, `dstip → dst_ip`, `dstport → dst_port`, `devname → host`,
...). Firewall-style CSV exports with source/destination IPs, destination and
optional source ports, an action and an optional protocol are normalized to the
canonical `src_ip`, `dst_ip`, `dst_port`, `src_port`, `action` and `protocol`
fields even when headers use spaces, camelCase or common synonyms
(`Source IP`, `SrcIP`, `IP sorgente`, `Porta destinazione`, `Azione`, ...), so
Sigma firewall rules and `category: firewall` log sources work against them.
The schema is data-driven, not bound to a specific vendor: for different
layouts configure `csv_delimiter`, `csv_quotechar`, `csv_escapechar`,
`csv_skipinitialspace`, `csv_encoding`, `csv_has_header` / `csv_columns`,
`csv_aliases` (canonical → source names) and `csv_mapping` (header → canonical
field); set `csv_auto_aliases: false` to keep only raw columns plus your
explicit mappings. IOC matching runs on every
line and on the parsed `user_agent` field, so IP/CIDR and known malicious
user-agent indicators are both detected. Use `--files` / `--logs` / `--evtx` on the command line to add paths and enable the
module without editing the configuration.

EVTX records are parsed with `python-evtx` and flattened to Sigma fields
(`EventID`, `Channel`, `Computer`, `EventData`/`UserData` values). EVTX shares
`rules.sigma_dirs` with the other modules, selects rules with
`product: windows` and filters them by `service`/`channel` and category;
`evtx.extra_sigma_dirs` adds EVTX-only directories (which may also hold
curated rules without a logsource). `evtx.hayabusa_dirs` loads Hayabusa-rules
trees (`sigma/` and `hayabusa/` plus `config/`): the curated Hayabusa rules
take precedence over SigmaHQ duplicates by title and Hayabusa's deprecated,
unsupported, noisy and excluded rules are skipped. YARA rules on the record XML: log-oriented rules
(`LOG_*`/`EVTX_*`) from `rules.yara_dirs` are applied automatically
(`evtx.auto_log_yara`, default true), while `evtx.yara_dirs` adds extra
directories without loading the binary file corpus; IOC matching is always
enabled. With
`use_processes: true`, EVTX files are
scanned in worker processes and large files are split along their 64 KB chunks,
so a single multi-hundred-megabyte Security log scales across all workers.

Two filters keep large log sets manageable:

- **Field gating.** A rule that only reads named fields (for example
  `Image|endswith`) is evaluated only when the line provides at least one of
  those fields. A missing field never matches an empty literal, so a rule such
  as `c-useragent: ''` does not fire on every line that has no user agent.
- **Log-source filtering.** Keyword and negation-only rules can match any text.
  They run only when their Sigma `logsource` matches the parsed format: web
  rules for Apache/Nginx/JSON/raw logs (`product: web`, `service: access-log`,
  `category: webserver`), proxy rules (`category: proxy`) for Squid/HAProxy and
  generic JSON/KV/raw logs, and Linux rules for syslog. Field-based rules run
  through the same compatibility check for concrete formats, while CSV/Zeek
  rows also validate `service` against `Channel` and category-required fields.
  Rules without a `logsource` (the bundled internal `web-logs` pack)
  always run.

With `use_processes: true` the files are scanned by worker processes, which is
what makes the full SigmaHQ set practical on multi-million-line logs. Keep
`sigma_dirs` limited to the bundled `web-logs` pack for a fast web-log profile,
and add the external Sigma sets when full coverage is needed.

### YARA engine and performance

`scan.yara_engine` selects how `.yar`/`.yara` files are compiled and matched:

| Value | Behaviour |
|---|---|
| `auto` | Default. Hybrid: YARA-X compiles the rules it accepts; files it rejects are compiled with `yara-python`, so no rule is lost. Falls back to `yara-python` when `yara-x` is not installed. |
| `yara-python` | The legacy C engine only. |
| `yara-x` | VirusTotal's Rust engine only (stricter syntax; an unsupported rule is an error). |

`files.yara_fast: true` runs YARA in fast mode (about 1.5–2× faster) at the cost
of string offsets in findings; `files.yara_timeout` caps the time spent on a
single pathological file (`0` = no limit).

For database cells, `rules.yara_db_full: true` (default) applies the whole
`rules.yara_dirs` set to BINARY/TEXT/JSON columns; set it to `false` and list a
smaller subset in `rules.yara_db_dirs` when full coverage is too expensive for
large schemas. `rules.python_dirs` defaults to the bundled internal database
packs (`db`, `generic`, `joomla`, `wordpress`, `drupal`, `magento`, `moodle`,
`phpmyadmin`, `prestashop`); add external directories to extend it, or include
`~/.local/vindex/internal/<pack>` / `vindex/data/rules/internal/<pack>` if you
override the list.

### HTTP and firewall noise filters

`logs.http_filter` reduces noise from failed web requests in access logs. A
match that carries an HTTP `status` meaning the request did **not** succeed is
handled like a 404: a few are dropped, and many repeated ones (same rule, same
client, same status — fuzzing or reconnaissance) collapse into one aggregated
finding once `http_repeat_threshold` is reached. `5xx` is never dropped (a
server error often means the exploit worked); statuses not in
`http_failed_statuses` are kept unchanged. Set `http_filter: false` or
`http_failed_statuses: []` to disable.

For SQL-injection log matches (internal and downloaded rules), HTTP 404
requests are discarded; successful requests (2xx/5xx) are rated `HIGH`; a
successful `GET` whose `body_bytes_sent` is at least
`sql_injection_critical_bytes` (default 100000) is raised to `CRITICAL`; other
failed statuses are capped at `MEDIUM`. The bundled SQL-injection rule checks
both the decoded request target and the `User-Agent` header, so payloads
injected into either field are matched.

Independently of the rule, any remaining web-log finding whose HTTP request
ended with `403` or `404` is downgraded by one severity level (`CRITICAL` ->
`HIGH` -> `MEDIUM` -> `LOW` -> `INFO`).

When a downloaded Sigma rule detects the same category on the same log event
as a bundled internal rule (for example SQLi), the duplicate downloaded finding
is discarded. Distinct findings on the same line (for example a scanner
User-Agent and an SQLi payload) are all kept. Aggregation groups rotated files
that share the same base name (`access.log`, `access.log.1`,
`access.log-20261216-00`).

`logs.firewall_filter` applies direction-aware IOC handling to firewall rows:
outbound traffic to an IOC keeps its severity (potential C2/lateral movement),
while a single inbound IOC hit from the internet is internet noise below
`firewall_inbound_repeat_threshold` occurrences and is dropped; above it,
allowed traffic keeps its severity while blocked/failed traffic is downgraded
one level. `firewall_allowed_actions`/`firewall_blocked_actions` map the
`action` field to "succeeded"/"blocked", and `firewall_repeat_threshold` is the
generic blocked-IOC repeat threshold.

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
  # Custom upstream archives (defaults are the official YARA-Rules, SigmaHQ
  # and Hayabusa-rules repositories).
  # yara_url: https://github.com/Yara-Rules/rules/archive/refs/heads/master.zip
  # sigma_url: https://github.com/SigmaHQ/sigma/archive/refs/heads/master.zip
  # hayabusa_url: https://github.com/Yamato-Security/hayabusa-rules/archive/refs/heads/main.zip
  sigma_dest: rules/external/sigma
  yara_dest: rules/external/yara
  hayabusa_dest: rules/external/hayabusa
  extra_rules_dir: rules/external/extra
  ioc_dir: rules/external/iocs
  feeds: [tweetfeed, c2intel-domains, c2intel-ips, et-compromised, spamhaus-drop, openphish]
  # The standard public set (signature-base YARA and C2 IOCs, Trellix YARA,
  # ESET YARA, Citizen Lab YARA, bartblaze YARA, ReversingLabs YARA,
  # YARA-Forge core, Blocklist Project ransomware, Tor exit nodes, mthcht
  # awesome-lists) is installed unless disabled.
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
* The feed set is selected under `update.feeds`; the deprecated `--feed` flag
  only maps to `--only feeds` and does not filter individual feeds.
* `vindex update --list` and `--dry-run` are handled by the repo-local update
  path: with the default persistent install pass `--no-persistent` to list or
  preview without installing.

Always check the upstream license before redistributing downloaded rules.

## Scenarios

`scenarios` runs read-only SQL hunts after the table scan. Each scenario maps
`{alias}` placeholders to table-name suffixes, so the same rule works with any
CMS prefix (`wp_`, `jos_`, `site_`, …).

```yaml
scenarios:
  enabled: true
  # dirs defaults to the bundled scenarios
  # (vindex/data/rules/internal/scenarios; persistent: ~/.local/vindex/internal/scenarios)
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

## Repeat aggregation

Log and EVTX findings that repeat for the same rule, asset and primary subject
(IP, account, process or path when present) are collapsed into one finding when
their count reaches `scan.aggregate_repeat_threshold` (default 5):

```yaml
scan:
  aggregate_repeats: true
  aggregate_repeat_threshold: 5
```

The aggregated finding keeps the original rule metadata and a representative
event, adds `meta.occurrences`, `meta.first_seen`, `meta.last_seen` and
`meta.sample_locations` for evidence navigation. Clusters below the threshold
stay one finding per event. Set `aggregate_repeats: false` to disable.

## Ransomware inspection

`ransomware.paths` lists directory trees inspected for ransom notes and
encrypted-file suffixes. It is also enabled automatically on the target trees
of `--auto` scans when those indicators are found.

```yaml
ransomware:
  paths: ["/evidence/host1"]
```

## Chain of custody and timelines

Scans with input files (files, logs, EVTX, exports, ransomware and external
events) write a chain-of-custody record by default; a database-only scan has no
input files and therefore no manifest. `custody.manifest: true` produces
`scan_<ts>.manifest.csv` (each input file with its SHA-256, size, mtime and what
the scan did with it — scanned, duplicate, skipped) plus `scan_<ts>.custody.json`
(tool version, host, command line, configuration digest and the hash of every
output). `custody.dir` sets where they are written; empty means the output
directory. Disable with `--no-manifest` or `custody.manifest: false`.

A chronological export of parsed events is available but off by default because
a full timeline of large event logs is big:

```yaml
timeline:
  enabled: true
  scope: "all"            # all | matches (only records with a finding)
  path: ""               # empty: <output_dir>/scan_<ts>_timeline.csv

plaso:
  enabled: true
  path: ""               # empty: <output_dir>/scan_<ts>_plaso.csv
```

The `timeline` CSV uses Timesketch-compatible `datetime`/`message`/
`timestamp_desc` columns and can be imported as-is. `plaso` exports the same
timeline in the plaso log2timeline (L2T) CSV format, so it is usable without
installing plaso.

## Exports (informational context)

`exports.paths` lists CSV or `key=value` network/auth exports derived from logs
(for example firewall or auth dumps). They are not native logs: anomalies and
IOCs from them are tagged `extract` and rated `LOW`. `exports.timezone` is the
IANA zone used for timestamps that carry no numeric offset (default `UTC`, no
locale assumption). `exports.internal` is kept for backward compatibility;
prefer `network.internal`.

## Cleanup and quarantine

The `clean` section configures eradication and recovery (`vindex clean …`):
quarantine directory, backup directory and retention. Destructive operations
back up and hash the item first unless `skip_backup` is set, and ask for
confirmation unless `require_confirmation` is false (the CLI also exposes
`--yes`, `--dry-run` and `--skip-backup`).

```yaml
clean:
  quarantine_dir: "~/.local/vindex/quarantine"
  backup_dir: "~/.local/vindex/backups"
  require_confirmation: true
  default_action: "quarantine"   # quarantine | delete | restore | ignore
  max_quarantine_size: 1073741824
  quarantine_retention_days: 30
```

## Internal networks and finding suppressions

Downloaded rule sets cannot know a client's public NAT ranges, service accounts
or expected boot processes. Vindex keeps the rules untouched and exposes two
generic mechanisms instead.

### `network.internal`

List the client ranges that behave like local networks in addition to RFC1918,
loopback and link-local addresses:

```yaml
network:
  internal:
    - "203.0.113.0/24"
    - "198.51.100.0/24"
```

The same list can be passed on the command line with `vindex scan --internal`,
which overrides the configured `network.internal`:

```bash
vindex scan --logs /var/log/auth.log --internal 198.51.100.0/24,10.0.0.0/8
```

Sigma rules that exclude local IPs in `filter*` selections (for example
`Failed Logon From Public IP`, SMB/RDP logon rules or MSSQL failed-logon
rules using textual prefixes such as `CLIENT: 10.`) receive these networks in
the same filter selection, for both memory evaluation and SQL translation.
Export anomaly analysis uses the same list, merged with the legacy
`exports.internal` setting.

### `suppress`

Suppression rules are evaluated before findings reach any output handler. Every
configured selector must match:

* `rule` — case-insensitive glob against the rule name or rule id (`*DcSync*`).
* `origin` — scan module: `db`, `files`, `logs`, `evtx`, `exports`, ...
* `field` — field looked up in `matched_data.fields`, `matched_data` and `meta`.
* value predicate — at least one of `equals`, `contains`, `glob`, `regex`
  (case-insensitive) or `cidr` (matches any IPv4/IPv6 found in the field).
  A value predicate requires `field`; `field` alone requires `rule` or `origin`.

```yaml
suppress:
  - rule: "*DcSync*"
    field: SubjectUserName
    equals: "MSOL_abc123"
    reason: "Entra Connect service account"
  - rule: "*Sacrificial Process*"
    field: Image
    glob: '*\\System32\\smss.exe'
    reason: "Windows boot process"
  - rule: "User Logoff Event"
    origin: evtx
    reason: "Informational logoff noise"
```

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
  mapping_dir: "~/.local/vindex/pseudonymization"   # legacy mapping dir (compat only)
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
LLM. Handlers without a file twin (console, table, sqlite) emit only the
pseudonymized view. The HTML `.ai.*` report carries a 🔒 badge.

Pseudonyms are **semantic and format-preserving** (emails look like emails,
private IPs stay in RFC1918 space, credit cards stay Luhn-valid) and
**deterministic within a scan** — the same original value always maps to the
same token. Mappings are stored in the `pseudo_mappings` table of the unified
SQLite output DB, partitioned by `scan_id`; no separate `*_pseudo.db` file is
created. The mapping rows are the sensitive reversal key and the unified DB
must be protected like the clear report. `mapping_dir` is kept only for
backward compatibility with legacy mapping files.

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

# Restore originals in an LLM response using the mappings in the output DB
vindex ai decode scan_20261115_143207 \
  --input llm_response.json \
  --output decoded_response.json
```

`ai decode` accepts JSON, JSONL or plain text and restores exact tokens first,
then (by default) tolerates LLM-mutated tokens (casing/punctuation drift) with
`--fuzzy`; unknown tokens are left as-is.

```bash
# Build a compact, anonymized triage packet for an LLM from a scan in the output DB
vindex ai export scan_20261115_143207 \
  --output triage.json \
  --format json --max-tokens 8000

# Same packet as Markdown
vindex ai export scan_20261115_143207 --format markdown

# Pseudonymize a scan's findings as JSONL using its mappings in the output DB
vindex ai encode scan_20261115_143207 \
  --output findings.ai.jsonl

# Export containment IOCs from scan findings in the output DB
vindex report ioc scan_20261115_143207 --format csv --output iocs.csv
vindex report ioc scan_20261115_143207 --format stix2 --output iocs.stix
vindex report ioc scan_20261115_143207 --format firewall --output blocklist.txt

# Post-scan reports
vindex report html scan_20261115_143207 --output report.html
vindex report csv scan_20261115_143207 --output findings.csv
vindex report json scan_20261115_143207 --output findings.json
vindex report timeline scan_20261115_143207 --output timeline.csv
vindex report plaso scan_20261115_143207 --output plaso.csv
```

`vindex report html` uses the same rich renderer as the live scan HTML output
(grouped findings, evidence panels, scan id, rule filters and the searchable
Exclude rules drawer), so DB-generated reports have the same content and size
characteristics as the scan report.
