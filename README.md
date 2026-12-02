# Vindex

**Database scanner for incident response** — inspect database contents against
YARA rules, Sigma rules, custom DSL rules, Python callables and indicator
feeds (IOC), without wiping or "condemning" the evidence first.

> **Name origin.** In archaic Roman law the *vindex* was not a passive figure:
> they physically intervened to stop forced execution, contested the claim and
> personally assumed the burden of procedural verification. Transposed to DFIR:
> when a database or web application is under suspicion of compromise, Vindex
> inspects tables and stored evidence with objective rules to separate the
> legitimate from the illicit.

---

## Features

| Area | What you get |
|------|--------------|
| Modules | SQL databases, file systems and log files, independently or together (`sql`, `files`, `logs`) |
| Databases | SQLite (built in), MySQL (asyncmy) and PostgreSQL (asyncpg) via optional extras |
| Rule engines | YARA, Sigma (in-memory evaluation), JSON/YAML DSL, restricted Python |
| IOCs | CSV, MISP JSON, STIX2 bundles; exact hashes, IP/CIDR in text, Aho-Corasick substring matching |
| IOC feeds | `vindex update-iocs` pulls URLhaus, ThreatFox, TweetFeed, C2IntelFeeds, ET, Spamhaus, OpenPhish and normalises them |
| Rule updates | `vindex update` refreshes the official *YARA-Rules* and *SigmaHQ* sets, standard APT/IOC sources and IOC feeds in one run |
| Detection packs | `packs/` ships curated database post-exploitation rules (Joomla/JCE, WordPress, Drupal, Magento, PrestaShop, Moodle, phpMyAdmin, web logs, generic) |
| Correlation | Read-only SQL scenarios join tables (recent WordPress/Joomla/Magento/PrestaShop/Moodle/Drupal admins), with custom inline or YAML hunts |
| Scale | Per-table workers (one connection each), configurable batching, streamed rows and Sigma SQL push-down |
| Resilience | SQLite checkpoints, `--resume` to continue an interrupted scan |
| Output | JSONL, SARIF 2.1.0, console and results-table writers, combinable |
| Safety | Parameterised DB access, restricted Python namespace, blob-size limits |

---

## Installation

> **Use a virtual environment.** Installing into the system Python is no longer
> recommended: it conflicts with OS packages, needs `--break-system-packages`
> on modern distributions, and makes upgrades unmanageable.

### 1. Create and activate a virtual environment

```bash
git clone https://github.com/crazyworlds/vindex.git
cd vindex

python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate

python -m pip install --upgrade pip
```

### 2. Install Vindex

Standard install (SQLite, YARA, DSL/Python rules):

```bash
pip install .
```

With every optional backend (Sigma translation, MySQL, PostgreSQL, STIX2):

```bash
pip install ".[all]"
```

Individual extras: `mysql`, `postgresql`, `sigma`, `stix`, `fast`.

For development (editable install plus test and lint tooling):

```bash
pip install -e ".[dev]"
```

### 3. Verify

```bash
vindex version
vindex --help
```

Deactivate the environment with `deactivate` when done. To recreate it later,
delete `.venv/` and repeat the steps above.

### Run without installing

```bash
python run.py --help
```

The `run.py` launcher in the project root is equivalent to the `vindex`
console script.

---

## Quick start

```bash
# 1. Generate a configuration file
vindex init-config --out config.yaml

# 2. Download the official rule sets (optional)
vindex update-rules --kind all

# 3. Inspect what would be scanned
vindex scan --config config.yaml --db-uri "sqlite:///target.db" --dry-run

# 4. Scan
vindex scan --config config.yaml --db-uri "sqlite:///target.db" \
    --output jsonl:results/scan.jsonl --output console
```

A minimal configuration:

```yaml
database:
  uri: "sqlite:///target.db"

scan:
  tables: ["*"]
  exclude_tables: ["tmp_*"]
  batch_size: 10000

rules:
  yara_dirs: ["rules/yara"]
  sigma_dirs: ["rules/sigma"]
  dsl_dirs: ["rules/dsl"]
  python_dirs: ["rules/python"]

iocs:
  dirs: ["iocs"]

output:
  handlers:
    - type: jsonl
      path: "results/scan.jsonl"
    - type: console
```

---

## CLI reference

| Command | Purpose |
|---------|---------|
| `vindex scan` | Scan database contents, files and/or logs against rules and IOCs |
| `vindex list-tables` | Show tables and columns of a database |
| `vindex test-rules` | Validate rule syntax without scanning |
| `vindex update-rules` | Download official YARA / Sigma rule sets |
| `vindex update` | Update base rule sets, configured extra sources and IOC feeds |
| `vindex scenarios` | List correlation scenarios (`--check` validates their SQL) |
| `vindex update-iocs` | Download and normalise public IOC feeds |
| `vindex list-scans` | List or clear resumable checkpoints |
| `vindex init-config` | Write a starter configuration file |
| `vindex version` | Print the version |

Useful `scan` options:

| Option | Description |
|--------|-------------|
| `-c, --config` | YAML configuration file |
| `--db-uri` | Override `database.uri` |
| `--modules` | `sql`, `files`, `logs` (comma-separated) |
| `--files` / `--logs` | Add file or log paths (repeatable) and enable the module |
| `--tables` / `--exclude-tables` | Comma-separated table patterns |
| `--batch-size` | Rows per batch (default `10000`) |
| `--workers` | Parallel table workers (default `4`) |
| `--resume / --no-resume` | Resume from the last checkpoint |
| `--output TYPE[:PATH]` | Repeatable output handler |
| `--no-cache` | Ignore the compiled-rule cache |
| `--dry-run` | Print the scan plan and exit |

---

## Rule engines

### YARA

Files with `.yar`/`.yara` extension are compiled and applied to `BINARY`,
`TEXT` and `JSON` columns. Blobs larger than `scan.yara_max_blob_size`
(64 MB by default) are skipped; `0` disables the limit.

```yara
rule suspicious_macro
{
    strings:
        $cmd  = "Shell"
        $exec = "Execute"
    condition:
        $cmd or $exec
}
```

### Sigma

`.yml`/`.yaml` rules are evaluated in memory. The supported detection subset
covers real-world rules:

- field modifiers: `contains`, `startswith`, `endswith`, `re` (+`i`), `base64`,
  `base64offset`, `cidr`, `fieldref`, `windash`, `cased`, `exists`, `all`
- keyword selections (lists of strings matched against any field)
- `field: null` matches missing/NULL values; `|exists` tests presence
- string comparisons are case-insensitive (Sigma default), `|cased` opts out
- list values are OR-ed unless `|all` is used
- unmodified string values support `*` and `?` wildcards
- conditions: `and`, `or`, `not`, parentheses, `1 of selection*`,
  `all of them`, `any of them`

Rules downloaded with `vindex update-rules` are used as-is; no conversion is
needed. All 3164 rules of the current SigmaHQ archive compile, and detection
fields are resolved against database columns through `sigma_mapping.overrides`:

```yaml
sigma_mapping:
  overrides:
    cs-uri-query: uri_query      # official webserver rule -> access_log table
    cs-referer: referer
    cs-user-agent: user_agent
    cs-method: method
```

That is how an official rule such as `web_webshell_regeorg.yml` matches a
table that stores web access logs. Unknown modifiers make the rule fail to
compile instead of silently matching with the wrong semantics.

```yaml
title: Encoded PowerShell Command
level: high
tags: [attack.t1059.001]
detection:
  selection:
    CommandLine|contains:
      - " -enc "
      - " -EncodedCommand "
  condition: selection
```

`rules.sigma_mode` accepts `memory`, `sql` or `auto`:

- `memory` — every row is fetched and matched in Python.
- `sql` / `auto` — the detection is translated to a parameterised `WHERE`
  clause and pushed down to the database, so only candidate rows travel over
  the wire. Matches are always re-verified in memory.

Push-down is applied only when Sigma is the only active engine and **every**
Sigma rule can be translated; otherwise Vindex falls back to a full scan so no
match can be lost. `|re` rules and unmapped fields are not translatable.

`sigma_mapping.overrides` maps Sigma field names onto real columns:

```yaml
sigma_mapping:
  auto_discover: true
  overrides:
    EventID: audit_logs.event_id
    Image: processes.image_path
```

### DSL (JSON/YAML)

```json
{
  "column": "email",
  "op": "regex",
  "value": "@evil\\.com$",
  "severity": "HIGH",
  "tags": ["phishing"]
}
```

Operators: `eq`, `ne`, `gt`, `lt`, `gte`, `lte`, `contains`, `startswith`,
`endswith`, `in`, `regex`, `like`.

### Python

Each `.py` file must expose `rule(row)` returning `bool`, `None` or a
`RuleMatch`. Rules run without `os`, `subprocess`, `eval` or `importlib`.

```python
from vindex.models import RuleMatch

def rule(row: dict):
    if row.get("failed_logins", 0) > 100:
        return RuleMatch(
            rule_id="python:bruteforce",
            rule_type="PYTHON",
            rule_name="bruteforce_detector",
            severity="CRITICAL",
            matched_data={"failed_logins": row["failed_logins"]},
        )
    return False
```

### Post-exploitation packs

`packs/` contains a versioned, curated rule set for **database contents**. It
covers what official host rules cannot see: rogue CMS configuration, injected
content, stored web shells, credentials and attack artifacts.

| Pack | Highlights |
|---|---|
| `packs/generic` | web shell markers, obfuscated JavaScript, SQL injection fragments, reverse shells, API/private keys (redacted) |
| `packs/joomla` | CVE-2026-48907: vulnerable JCE versions, PHP-upload profiles, generated profile names, injected article content |
| `packs/wordpress` | `siteurl`/`home` hijack, `default_role=administrator`, web shells in `active_plugins`, injected post content |
| `packs/drupal` | injected body content and PHP input filter enabled |
| `packs/magento`, `packs/prestashop`, `packs/moodle` | store URL and configuration hijack, script injection |
| `packs/phpmyadmin` | `pma__history` SQL writing files or enabling server-side execution |
| `packs/web-logs` | Log4Shell, traversal, SQLi, webshell probes and scanner user agents in log tables |

```yaml
scan:
  tables: ["*"]
rules:
  sigma_dirs:
    ["packs/generic", "packs/joomla", "packs/wordpress", "packs/drupal",
     "packs/magento", "packs/prestashop", "packs/moodle", "packs/phpmyadmin",
     "packs/web-logs"]
  sigma_mode: memory
  python_dirs: ["packs/generic", "packs/joomla", "packs/wordpress"]
iocs:
  dirs: ["iocs/feeds"]
```

Rules whose columns are missing from a table do not match, so a full database
scan is safe. See `packs/README.md` for the full catalog, false-positive notes
and the interpretation guidance.

### File and log scanning

Files and logs are independent modules; a database is not required:

```bash
vindex scan --config config.yaml --modules files --files /var/www
vindex scan --config config.yaml --modules logs --logs "/var/log/nginx/*.log*"
vindex scan --config config.yaml --modules sql,files,logs
```

```yaml
scan:
  modules: ["sql", "files", "logs"]
files:
  paths: ["/var/www"]
  exclude: ["**/.git/**", "**/node_modules/**"]
  max_file_size: 67108864
logs:
  paths: ["/var/log/nginx/*.log*"]
  format: auto
  sigma_dirs: ["packs/web-logs"]
```

File scanning applies YARA, sha256/sha1/md5, filename and text IOCs. Log
scanning parses Apache/Nginx combined, JSON, syslog, `key=value` or raw lines,
evaluates Sigma rules (default `packs/web-logs`) and matches IOCs on every
line, including IPv4/IPv6/CIDR indicators and `user_agent` entries.
Findings include the path and, for logs, the line number. `.gz` logs are read
transparently.

### Correlation scenarios

`packs/scenarios/` contains read-only SQL joins for questions a per-row rule
cannot answer, such as "which WordPress administrator was created in the last
30 days?" (``wp_users`` joined with ``wp_usermeta``) or "which Joomla account is
in Super Users?" (``users`` joined with ``user_usergroup_map``). Table aliases
match any prefix, so the same scenario works with ``wp_``, ``jos_`` or a custom
prefix. Custom hunts can be inline in the configuration or dropped in
``scenarios.dirs``:

```yaml
scenarios:
  enabled: true
  dirs: ["packs/scenarios"]
  inline:
    - name: Admin with external email
      severity: HIGH
      tables:
        users: users
      query: |
        SELECT id, email FROM {users} WHERE email LIKE '%@example.test'
```

Only a single ``SELECT``/``WITH`` statement is accepted, and write/DDL/file
keywords are rejected. A scenario whose tables are missing is skipped.

### IOC feeds

`vindex update-iocs` downloads and normalises public feeds into the CSV schema
used by the IOC loader:

```bash
vindex update-iocs --list
vindex update-iocs --feed all --dest iocs/feeds
vindex update-iocs --feed tweetfeed,c2intel-ips,et-compromised --dest iocs/feeds
```

Keyless feeds: `tweetfeed`, `c2intel-domains`, `c2intel-ips`, `et-compromised`,
`spamhaus-drop`, `openphish`, `feodo`. `urlhaus` and `threatfox` need a free
abuse.ch Auth-Key (`ABUSECH_AUTH_KEY`), required for file exports since
October 2026.

### IOC matching

Sources are read from directories plus explicit CSV, MISP and STIX2 files.
Supported types: MD5, SHA1, SHA256, IPv4, IPv6, domain, URL, filename, email,
user agent, CIDR and regex. Hashes and IPs match exactly; substrings are matched with a
single Aho-Corasick pass per cell, and CIDR entries match addresses found inside
the text.

```csv
type,value,source,tags,severity,meta_json
hash_sha256,d2b...,feed-1,mware,HIGH,"{}"
domain,evil-c2.com,feed-1,c2,CRITICAL,"{}"
```

---

## Updating rules from upstream

```bash
vindex update-rules --kind all
vindex update-rules --kind yara  --yara-dest rules/yara
vindex update-rules --kind sigma --sigma-url https://example.org/sigma.zip
```

Defaults point at the official archives:

- `https://github.com/Yara-Rules/rules`
- `https://github.com/SigmaHQ/sigma`

Archives are extracted, nested directories flattened, and Sigma's `rules/`
folder promoted to the destination root. `rules-emerging-threats` and
`rules-threat-hunting` are kept as separate directories.

### Unified update

```bash
vindex update --config config.yaml
vindex update --only sources
vindex update --only feeds
vindex update --only emergency   # sources + feeds only, skip base archives
vindex update --list
```

The default sources are signature-base (YARA and C2 IOCs), Trellix YARA, ESET
YARA, Citizen Lab YARA (CC BY 4.0) and Blocklist Project ransomware domains.
User entries under `update.sources` are appended; `standard_sources: false`
disables the built-in set.

---

## Resume and checkpoints

Every table's progress is stored in `~/.cache/vindex/checkpoints.db`. To
continue an interrupted scan, keep the same `scan.scan_id` and enable resume:

```yaml
scan:
  scan_id: "case-2026-001"
  resume: true
```

Inspect or clear stored progress:

```bash
vindex list-scans
vindex list-scans --scan-id case-2026-001 --clear
```

---

## Configuration

`config.example.yaml` documents every option. `database.uri` accepts:

- `sqlite:///path/to.db`
- `mysql://user:pass@host/db`
- `postgresql://user:pass@host/db`

Structured credentials are supported too (no URI needed), with `${ENV:VAR}`
interpolation so secrets never live in the file:

```yaml
database:
  type: postgresql          # or mysql
  host: db.internal
  port: 5432
  username: vindex
  password: ${ENV:DB_PASSWORD}
  database: app
  ssl_mode: verify-full     # PostgreSQL
  ssl_root_cert: /etc/ssl/root.pem
  connect_timeout: 10
```

Explicit fields override URI components, so a URI can carry the host and the
password can come from the environment. Authentication options:

| Option | MySQL | PostgreSQL |
|--------|:-----:|:----------:|
| `host` / `port` / `username` / `password` / `database` | ✅ | ✅ |
| `unix_socket` (peer/socket auth) | ✅ | ✅ |
| `ssl_ca` / `ssl_cert` / `ssl_key` | ✅ | ✅ |
| `ssl_mode` (`require`, `verify-full`, …) | — | ✅ |
| `ssl_root_cert` | — | ✅ |
| `connect_timeout` | ✅ | ✅ |
| `charset` | ✅ | — |
| `extra_params.auth_plugin` | ✅ | — |
| `extra_params.passfile` (pgpass) | — | ✅ |

Credentials are never logged. MySQL and PostgreSQL report authentication
failures verbatim (for example *Access denied* or *password authentication
failed*) and exit with status 1.

See [`docs/configuration.md`](docs/configuration.md) for the full reference.

---

## Output

Multiple handlers can run at once with `--output` or `output.handlers`:

- `jsonl` — one JSON object per match, streamed and flushed per line
- `sarif` — SARIF 2.1.0 log written on completion
- `console` — Rich-formatted matches and per-table summary
- `table` — matches inserted into a `scan_results` table (name configurable)

---

## Architecture

```
vindex/
├── run.py                 # CLI launcher (root)
├── vindex/
│   ├── cli.py             # Typer commands
│   ├── config.py          # Pydantic settings + env interpolation
│   ├── models.py          # RuleMatch, RowBatch, TableSpec, ...
│   ├── core/scanner.py    # Orchestration, batching, concurrency
│   ├── db/                # AbstractDatabase + SQLite implementation
│   ├── rules/             # YARA, Sigma, DSL, Python engines + cache/updater
│   ├── ioc/               # Loaders (CSV/MISP/STIX) + matcher
│   ├── checkpoint/        # SQLite checkpoint store and manager
│   ├── output/            # JSONL, SARIF, console, table handlers
│   └── utils/             # Sigma field mapping
├── tests/                 # Unit + SQLite integration tests
└── docs/                  # Configuration, rules and usage guides
```

Scan flow:

1. load configuration (YAML + environment)
2. connect to the database and discover tables
3. compile rules (with disk cache) and build IOC matchers
4. stream each table in batches; run every eligible engine per batch
5. emit matches to all output handlers and update the checkpoint
6. finalise outputs and print a per-table summary

---

## Development

```bash
pip install -e ".[dev]"
pytest                 # 56+ tests, SQLite integration included
ruff check vindex tests
```

Continuous integration runs lint, tests (Python 3.11–3.13) and a wheel build
via GitHub Actions.

---

## Security notes

- Python rules execute in a restricted namespace; still, only run rule sets
  you trust.
- Credentials are never logged; prefer `${ENV:VAR}` or a secret manager.
- YARA scans only designated columns and enforces a configurable blob limit.
- SQL identifiers come from schema introspection, never from rule input.

---

## License

GNU General Public License v3.0 — see [LICENSE](LICENSE).
