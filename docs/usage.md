# Usage — Vindex

Vindex is a CLI tool that scans database contents against Sigma rules, YARA
rules, custom DSL rules, Python callables, and IOCs.

## Install

Supported platforms are Linux, Windows and macOS (x86_64 10.13+, arm64 11+;
wheels for CPython 3.11–3.13, with the 4.5.2 universal2 wheel on older macOS).
BSD builds third-party extensions from source (Rust toolchain for `pydantic-core`
and `yara-x`, C compiler/OpenSSL for `yara-python`). Always install inside
a virtual environment; installing into the system Python is discouraged and
blocked by default on modern distributions (PEP 668).

```bash
git clone https://github.com/crazyworlds/vindex.git
cd vindex

python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
python -m pip install --upgrade pip

pip install .                  # everything: SQLite, YARA, Sigma, EVTX (python-evtx), MySQL, PostgreSQL, STIX2
# pip install -e ".[dev]"      # development (editable + pytest + ruff + mypy)
```

Released versions are published to PyPI as `vindex-dfir`
(`pip install vindex-dfir`). The `vindex` console script is installed into the
environment. Alternatively run `python run.py`. Remember to `deactivate` when finished, and delete
`.venv/` to start over.

## Upgrading

Pulling new code does not update an existing install; reinstall it. One command
detects how Vindex was installed and reinstalls (including `git pull` for a
local checkout). It also auto-detects a project `.venv` when run outside a
virtualenv, so you don't have to activate it first:

```bash
git pull
vindex upgrade            # detect source/venv, pull, reinstall
vindex upgrade --check    # show the command without running it
vindex upgrade --no-pull  # skip git pull
vindex upgrade --no-venv  # do not auto-use a project .venv
vindex upgrade --branch dev  # check out and pull a specific branch (default: main)
```

Flags: `--source PATH|git+URL|SPEC`, `--python PATH`, `--no-deps`,
`--editable/--no-editable`, `--branch NAME`, `--break-system-packages`,
`--yes`. Manual equivalent (inside the active venv, note the trailing `.`):

```bash
pip install --force-reinstall --no-deps .
```

An **editable** install (`pip install -e .`) already reflects code changes; only
reinstall when dependencies change.

## Configuration

```bash
vindex init-config --out config.yaml
vindex init-config --out config.yaml --preset minimal   # essential sections only
```

Edit `config.yaml` and set at least `database.uri`. Supported URI schemes:

- `sqlite:///path/to/db.sqlite`
- `mysql://user:pass@host/db`
- `postgresql://user:pass@host/db`

`${ENV:VAR}` placeholders in the YAML file are resolved from the environment.

## First run: download the rules

**Run `vindex update` before anything else.** Vindex only ships the bundled
internal packs (`vindex/data/rules/internal/`); the bulk of the YARA, Sigma and
IOC rule sets is downloaded. Without this step `rules/external/` is empty and
scans find almost nothing.

```bash
vindex update            # = --only all: base archives + extra sources + IOC feeds
```

## Persistent install (`~/.local/vindex`)

Re-downloading the rule sets on every scan is slow. Install them once into a
persistent user directory (`~/.local/vindex` by default) and reuse them.
`vindex update` installs into the persistent directory **by default**:

```bash
# Install everything into ~/.local/vindex (base + sources + IOC feeds)
vindex update

# Limit scope: only base rules, or only IOC feeds
vindex update --only base
vindex update --only feeds
```

Use `--no-persistent` to write into the repository's `rules/external/…`
directories instead (the old default).

Then scan. `--persistent` is **on by default**: Vindex checks at startup that
the install exists and is fresh (younger than `update.freshness_days`, default
7 days). When it is missing or stale and the terminal is interactive, Vindex
asks whether to download everything now (a full persistent install); if you
decline — or the run is not interactive — it keeps using the local paths and
prints a suggestion to run `vindex update`. When the persistent install exists,
its directories (`~/.local/vindex/rules/yara`, `~/.local/vindex/rules/sigma`,
`~/.local/vindex/rules/extra/…`, `~/.local/vindex/iocs/`,
`~/.local/vindex/internal` for the bundled internal rules) are added in front of
the local paths so persistent definitions take precedence without replacing
the local ones:

```bash
vindex scan --config config.yaml --db-uri "sqlite:///target.db"
```

To fall back to the non-persistent paths only, pass `--no-persistent`:

```bash
vindex scan --no-persistent --config config.yaml --db-uri "sqlite:///target.db"
```

The persistent directories are:
- `~/.local/vindex/rules/yara` — official YARA rule set
- `~/.local/vindex/rules/sigma` — official Sigma rule set
- `~/.local/vindex/rules/hayabusa` — Hayabusa-rules trees (EVTX)
- `~/.local/vindex/rules/extra/{yara,sigma}/<source>` — extra repositories (signature-base, Trellix, …)
- `~/.local/vindex/iocs/` — one CSV per IOC feed
- `~/.local/vindex/internal/` — the internal rule packs bundled with Vindex, copied there on every `vindex update`
- `~/.local/vindex/whitelist/` — user-maintained reverse IOCs (allowlist)

Configure them under `update.persistent_dir` and `update.freshness_days` (see
`docs/configuration.md`).

## Quick scans (no config file needed)

For a fast look you can scan a single target straight from the command line.
`--db-uri`, `--files`, `--logs` and `--evtx` each enable their module
automatically and do not require a configuration file (the defaults under
`rules/` are used, so run `vindex update` first).

```bash
# Database — pick the URI scheme for your engine
vindex scan --db-uri "sqlite:///target.db"
vindex scan --db-uri "mysql://user:pass@localhost:3306/app"
vindex scan --db-uri "postgresql://user:pass@localhost:5432/app"

# Files — a directory, repeated paths and exclude globs
vindex scan --files /var/www/html
vindex scan --files /srv/site1 --files /srv/site2 \
    --files-exclude "*.log" "*/cache/*"

# Logs — access/error logs; format auto-detected (override with --logs-format)
vindex scan --logs /var/log/httpd
vindex scan --logs "/var/log/nginx/access.log" --logs-format apache

# EVTX — Windows Event Logs (Sigma Windows rules + IOCs)
vindex scan --evtx "/evidence/*.evtx"

# Auto — classify a directory and route each file to the right module
vindex scan --auto /evidence
vindex scan --auto /evidence --dry-run     # preview the classification
vindex scan --auto /evidence --modules logs  # restrict routing to one module
```

`--auto PATH` (repeatable, accepts files, directories or globs) inspects each
file once and assigns it to a single module:

- **evtx** — `.evtx` extension or the `ElfFile\0` header magic (renamed event
  logs are recognised);
- **logs** — known log names (`*.log`, rotated `access.log.1`, `*.log.gz`,
  `syslog`, `auth.log`, `*.audit`, ...), CSV/TSV exports (`*.csv`, `*.tsv`,
  also `.gz`), or structured content (Apache/combined, syslog, JSON lines,
  `key=value`);
- **files** — everything else (YARA, hashes, IOC matching).

The matching modules are enabled automatically (unless `--modules` restricts
them) and configured excludes (`files.exclude`, `logs.exclude`,
`evtx.exclude`) are honoured. Ransom notes and encrypted-file suffixes found
in the target trees also enable the ransomware pass on those trees. Databases
are never auto-detected — a connection URI carries engine and credentials, so
keep passing `--db-uri` explicitly.

Combine modules in one run with repeated flags, e.g.
`vindex scan --db-uri "sqlite:///target.db" --files /var/www/html --logs /var/log/httpd`.
For everything else (tables, batch size, workers, outputs, resume) use a config
file, as described below.

## Update everything

```bash
vindex update --config config.yaml
vindex update --only sources
vindex update --only feeds
vindex update --only emergency   # sources + feeds, skip base archives
vindex update --list --no-persistent           # preview the repo-local plan
vindex update --dry-run --no-persistent        # preview without changes
```

`vindex update --only all` refreshes the official YARA-Rules, SigmaHQ
(including `rules-emerging-threats`) and Hayabusa-rules archives, the standard
public APT/IOC set (signature-base, Trellix, ESET, Citizen Lab, bartblaze,
ReversingLabs, YARA-Forge core, Blocklist Project, Tor exit nodes, mthcht
awesome-lists), every additional repository/IOC list declared under
`update.sources`, and the feeds listed under `update.feeds`. Set
`standard_sources: false` to skip the built-in set; user sources are appended
and a same-name entry overrides a standard one.
In a persistent install (default) the content lands under
`~/.local/vindex/` (`rules/yara`, `rules/sigma`, `rules/hayabusa`,
`rules/extra/<kind>/<name>`, `iocs/`, `internal/`); with `--no-persistent` extra
rules land in `rules/external/extra/sigma/<name>` or
`rules/external/extra/yara/<name>` and IOC sources become one CSV per source in
`rules/external/iocs/`.

`vindex update --list` and `--dry-run` are handled by the repo-local update
path; because the persistent install is the default, pass `--no-persistent`
when you only want to list or preview.

```yaml
update:
  standard_sources: true
  sources:
    - name: signature-base
      kind: yara
      url: https://github.com/Neo23x0/signature-base/archive/refs/heads/master.zip
      include: ["yara/*.yar", "yara/**/*.yar"]
    - name: signature-base-c2
      kind: ioc
      url: https://raw.githubusercontent.com/Neo23x0/signature-base/master/iocs/c2-iocs.txt
      parser: mixed
    - name: internal-sigma
      kind: sigma
      url: https://intranet.example/rules.zip
```

`kind: auto` infers sigma/yara/ioc from the URL; archives need `kind` when the
URL does not contain "sigma"/"yara". IOC parsers: `auto`, `urls`, `domains`,
`plain_ip`, `cidr`, `mixed`, `hosts`, `user_agents`, `regex_list`, `csv`,
`csv_first_column`, `misp`, `stix`.

## Update rules from upstream

```bash
vindex update --only base
vindex update --only sources
vindex update --only all   # default: base + sources + feeds
```

Downloads the official YARA-Rules, SigmaHQ and Hayabusa-rules archives and
flattens them into the destination directories (persistent by default;
`--no-persistent` writes to `rules/external/`).

## Update IOC feeds

```bash
vindex update --only feeds
```

Feeds are normalised to the CSV format read by the IOC loader. The feed set is
configured under `update.feeds` (defaults: `tweetfeed`, `c2intel-domains`,
`c2intel-ips`, `et-compromised`, `spamhaus-drop`, `openphish`; `feodo` is also
available). To change the set, edit `update.feeds` in the config, for example:

```yaml
update:
  feeds: [tweetfeed, c2intel-ips, et-compromised]
```

`urlhaus` and `threatfox` require a free abuse.ch Auth-Key:

```bash
export ABUSECH_AUTH_KEY="your-key"
```

`vindex update --only feeds --feed urlhaus,threatfox` is still accepted for
backward compatibility, but `--feed` is deprecated: it only maps to
`--only feeds` and does not select individual feeds. Keyed feeds are skipped
with a warning when the key is absent. Point `iocs.dirs` at the destination
directory to use the feeds during a scan (persistent mode adds
`~/.local/vindex/iocs` automatically).

## Post-exploitation packs

Vindex bundles curated rules for database contents in
`vindex/data/rules/internal/` (copied to `~/.local/vindex/internal/` on
`vindex update`): the generic `db` pack (code patterns, account anomalies,
upload profiles, SEO spam), generic web shell, obfuscated JavaScript, SQL
injection, reverse shell and credential detection, Joomla/JCE (CVE-2026-48907),
WordPress options and content, Drupal body fields, Magento/PrestaShop/Moodle
configuration and phpMyAdmin history. The bundled packs are already part of the
default `rules.sigma_dirs`, `rules.python_dirs`, `logs.sigma_dirs` and
`scenarios.dirs`, so no extra configuration is needed.

If you override a rule directory list, include the bundled paths again
(`~/.local/vindex/internal/<pack>` in persistent mode, or
`vindex/data/rules/internal/<pack>` from the source tree), for example
`sigma_dirs: ["rules/external/sigma", "~/.local/vindex/internal/generic"]`
alongside your other directories.

Use `sigma_mode: memory` when a pack rule cannot be translated to SQL; the
push-down optimiser only engages when every active Sigma rule is translatable.
See `vindex/data/rules/internal/README.md` for the rule catalog and
false-positive guidance.

## Correlation scenarios

Scenarios are read-only SQL joins executed after the table scan. The bundled
ones (enabled by default) list every administrator account (with its creation
date, no time window) for WordPress, Joomla, Magento 2, PrestaShop, Moodle and
Drupal 7/8+, Joomla mailbox/burst/never-logged checks, WordPress cloned-hash
and timestamp-tampering checks, plus a generic MySQL trigger check:

```bash
vindex scenarios --config config.yaml        # list active scenarios
vindex scenarios --config config.yaml --check  # validate SQL
```

Custom scenarios go in a directory listed under `scenarios.dirs` or inline in
the configuration. See `docs/configuration.md` for the full shape and
`docs/rules.md` for the query contract.

## Scan files, logs and EVTX

Modules are independent; a database is not required for files, logs or EVTX:

```bash
vindex scan --config config.yaml --modules files --files /var/www
vindex scan --config config.yaml --modules logs --logs "/var/log/nginx/*.log*"
vindex scan --config config.yaml --modules evtx --evtx "/evidence/*.evtx"
vindex scan --config config.yaml --modules sql,files,logs,evtx
vindex scan --config config.yaml --auto /evidence
# Treat a client's public NAT range as internal without editing the config
vindex scan --config config.yaml --evtx "/evidence/*.evtx" --internal 198.51.100.0/24
```

```yaml
scan:
  modules: ["sql", "files", "logs", "evtx"]

files:
  paths: ["/var/www"]
  exclude: ["**/.git/**", "**/node_modules/**"]
  max_file_size: 67108864

logs:
  paths: ["/var/log/nginx/*.log*"]
  format: auto
  # sigma_dirs defaults to the bundled web-logs pack (plus the persistent
  # Sigma directory in persistent mode)

evtx:
  paths: ["/evidence/*.evtx"]
  extra_sigma_dirs: []       # added to rules.sigma_dirs for EVTX
  yara_dirs: []              # opt-in extra YARA on record XML; LOG_*/EVTX_* from rules.yara_dirs are automatic
```

File scanning applies YARA rules, file hashes (sha256/sha1/md5), filename IOCs
and text IOCs. Log scanning parses Apache/Nginx combined, JSON, syslog,
`key=value`, raw lines and CSV (`.csv`/`.tsv`, also `.gz`; configurable
delimiter, quote/escape chars, header or explicit columns, encoding,
JSON-cell flattening, explicit header→field mapping and custom aliases), evaluates
the Sigma rules in `logs.sigma_dirs` (default: the bundled `web-logs` pack, in
persistent mode `~/.local/vindex/internal/web-logs`) and matches IOCs on every
line. Field rules
are gated on the fields present in the line, and keyword/negation rules run only
for their Sigma `logsource`; with `scan.use_processes: true` files are spread
across worker processes. Findings carry the
file path and line number in `meta` and `matched_data`; the `files`/`logs`
module summaries report files or lines scanned.

EVTX scanning parses `.evtx` records with `python-evtx`, flattens each record
to Sigma fields (`EventID`, `Channel`, `Computer`, `EventData`/`UserData`
values) and evaluates the Windows Sigma rules from the shared
`rules.sigma_dirs` (filtered by `service`/`channel` and category; additional
EVTX-only directories can be listed in `evtx.extra_sigma_dirs`), YARA rules on
the record XML (log-oriented `LOG_*`/`EVTX_*` rules from `rules.yara_dirs` are
applied automatically via `evtx.auto_log_yara`, enabled by default; list extra
directories in `evtx.yara_dirs`) and IOCs. Findings carry the file
path and `record_number` in `meta`/`matched_data`; the `evtx` module summary
reports files and records scanned. With `scan.use_processes: true`, files are
processed by worker processes and large EVTX files are split by 64 KB chunks,
so one large log also parallelizes across workers.

### Performance

- All YARA files in `rules.yara_dirs` are bundled into **one compiled set**, so
  each file is scanned in a single pass instead of once per rule file (the
  biggest win with the full external ruleset).
- `rules.yara_exclude` skips companion files (`utils/`, `deprecated/`,
  `includes/`, `index*.yar`) that are not standalone detections. A file that
  fails to compile is skipped individually; the rest keeps running.
- By default the whole `rules.yara_dirs` set is applied to database cells
  (`rules.yara_db_full: true`); repeated cell values are matched once per
  compiled set and matching runs in worker threads so it overlaps the file
  stage. For very large schemas set `rules.yara_db_full: false` and point
  `rules.yara_db_dirs` at a cheap subset (for example signature-base
  webshells), or leave it empty to disable YARA on DB cells.
- `scan.max_workers` defaults to auto (`min(8, cpu_count)`): YARA releases the
  GIL, and 8 workers are typically several times faster than 1–4. Set an
  explicit value to override; disk throughput may become the limit on
  slow/remote VMDK mounts.
- `files.yara_fast: true` runs YARA in fast mode (about 1.5–2× faster) at the
  cost of string offsets in findings; `files.yara_timeout` caps pathological
  files.
- Per-file scan results are cached in the unified SQLite output DB (`sqlite`
  handler) for the `files`, `logs` and `evtx` modules (`file_scans.module`).
  A file is reused without re-parsing or re-running YARA/Sigma/IOC matching
  when its module, path, SHA-256, `engine_version` (automatic fingerprint of
  the scanning engine sources, parser libraries and cache payload format) and
  `rules_version` (content fingerprint of the active rule files, IOCs and
  module settings) all match a previous completed scan; new findings point at
  the source scan via `meta.reused_from_scan`. The release version is stored
  separately as `app_version` and does not invalidate the cache by itself.
  SQL table scans are not file-cached (they use checkpoints for resume). EVTX
  caching is skipped when a timeline/reconciliation pass needs the record
  stream. Changing a rule, IOC, relevant scan setting or engine code
  invalidates the affected cache entries. The unified DB schema version is
  verified on open and pending schema migrations are applied automatically
  before the scan starts.


## Scan a database

```bash
vindex scan --config config.yaml --db-uri "sqlite:///target.db"
```

| Option | Description |
|--------|-------------|
| `-c, --config` | YAML config file |
| `--persistent / --no-persistent` | Use `~/.config/vindex` + `~/.local/vindex` definitions (default on) |
| `--db-uri` | Override the database URI |
| `--modules` | `sql`, `files`, `logs`, `evtx` (comma-separated) |
| `--internal / --internal-network CIDR` | Internal/NAT ranges treated as local (repeatable or comma-separated) |
| `--auto PATH` | Auto-classify files/directories into evtx, logs and files (repeatable) |
| `--tables` | Comma-separated table list (supports `schema.*`) |
| `--exclude-tables` | Comma-separated table exclusions |
| `--files` / `--files-exclude` | File paths to scan / exclude globs (repeatable) |
| `--files-max-size` / `--files-yara-timeout` | File size limit and per-file YARA timeout |
| `--files-follow-symlinks` / `--files-yara-fast` | Follow symlinks; fast YARA mode (boolean flags) |
| `--logs` / `--logs-exclude` / `--logs-format` / `--logs-sigma-dirs` | Log paths, excludes, format override and Sigma dirs |
| `--evtx` / `--evtx-exclude` / `--since` / `--until` | EVTX paths, excludes and time window |
| `--ransomware` | Directory tree to inspect for ransom notes/encrypted suffixes |
| `--exports` | CSV/`key=value` network/auth export for informational context |
| `--external-events` | Wazuh/Elastic/Hayabusa export to reconcile against EVTX |
| `--timeline` / `--timeline-scope` / `--plaso` | Export a Timesketch / plaso timeline CSV |
| `--no-manifest` | Skip the chain-of-custody manifest and run record |
| `--batch-size` | Rows per batch (default: from config, 10000) |
| `--workers` | Parallel table workers (default: auto = min(8, cpu_count)) |
| `--resume / --no-resume` | Resume from a checkpoint (defaults to config) |
| `--yara-engine` | `auto` \| `yara-python` \| `yara-x` |
| `--output TYPE[:PATH]` | Output handler: jsonl, csv, sarif, console, table, html, sqlite; merges with configured handlers by type (`@type` replaces one) |
| `--output-replace` | Replace configured output handlers with the CLI ones |
| `--ai-report / --no-ai-report` / `--ai-suffix` | Enable pseudonymized `.ai.*` dual output and set its suffix |
| `--no-cache` | Ignore the compiled-rule cache |
| `--dry-run` | Show the scan plan without scanning |
| `-v, --verbose` | Show per-rule skip details and one progress line per file |

Global options accepted by every command: `--no-banner`, `--full-banner`,
`--version / -V`.

## List tables

```bash
vindex list-tables --db-uri "sqlite:///target.db"
```

## Validate rules

```bash
vindex test-rules --rules-dir rules/external/sigma
# or validate only one engine type / emit JSON
vindex test-rules --rules-dir rules/external/sigma --type sigma --format json
```

## Manage checkpoints

```bash
vindex checkpoint list
vindex checkpoint rm case-001
```

Scans and checkpoints live in the unified SQLite output DB (by default
`~/.local/vindex/vindex_output.sqlite`, or the path configured on the `sqlite`
output handler). To resume, keep the same `scan.scan_id` and set
`scan.resume: true` (or pass `--resume`).

## Manage scans

Inspect and manage the scans recorded in the unified output DB:

```bash
vindex scans list                       # list recorded scans (--scan-id, --format json)
vindex scans show <scan_id>             # scan details and aggregate statistics
vindex scans rm <scan_id>               # delete a scan and dependent rows (--yes)
vindex scans diff <id_a> <id_b>         # compare two scans
```

All `scans` subcommands accept `--db-path` to point at a different unified
output database.

## On-demand login extraction

`vindex logins` reads firewall and system logs on demand (no Sigma/YARA/IOC
rules) and extracts admin, VPN and system login events with user, source IP,
host, service, status and locator. It accepts files, directories (walked
recursively; symlinked directories are not followed), globs, gzip logs, CSV/TSV
exports and `.evtx` files. With `--format auto` each file is recognized
automatically: EVTX by extension or magic header, CSV/TSV (including `.gz`) by
extension, and all other text logs line by line:

```bash
vindex logins /var/log/auth.log /evidence/fortigate.log
vindex logins /evidence/logs --kind admin,vpn --status failure
vindex logins /evidence/firewall.csv --since 2026-12-01 --output logins.html
vindex logins /evidence/logs --report-format json --output logins.json
```

Formats: `--format auto` (default), or any parser format (`syslog`, `firewall`,
`openvpn`, `cisco_asa`, `pfsense`, `paloalto`, `csv`, `json`, `kv`, ...).
Filters: `--kind admin|vpn|system`, `--status success|failure|logout`,
`--since`/`--until` (ISO-8601), `--exclude` (globs). `--output` writes a
standalone `.html`, `.csv` or `.json` report (format inferred from the suffix
or set with `--report-format`); `--max-events` caps the HTML event table
(`0` = unlimited).

## Reports and AI triage

Post-scan reports and AI helpers read from the unified output DB:

```bash
vindex report html <scan_id> --output report.html
vindex report csv <scan_id> --output findings.csv
vindex report json <scan_id> --output findings.json
vindex report timeline <scan_id> --output timeline.csv
vindex report plaso <scan_id> --output plaso.csv
vindex report ioc <scan_id> --format csv|stix2|firewall --output iocs.csv

vindex ai encode <scan_id> --output findings.ai.jsonl
vindex ai decode <scan_id> --input llm_response.json --output decoded.json
vindex ai export <scan_id> --format json|markdown --max-tokens 8000 --output triage.json
```

## Cleanup and quarantine

Eradication and recovery: quarantine, delete or restore matched items with a
DFIR-compliant backup and hash before any destructive action.

```bash
vindex clean list                    # list quarantined items (--scan-id, --format json)
vindex clean cleanup                 # remove old quarantine entries (--retention-days)
vindex clean run --scan-id <id>      # build and execute a cleanup plan
vindex clean run --results findings.jsonl --action quarantine --dry-run
```

`clean run` accepts `--action quarantine|delete|restore|ignore`, `--dry-run`,
`--yes` and `--skip-backup`. Settings live in the `clean` section of the
configuration (see `docs/configuration.md`).

## Chain of custody and timelines

Scans that process input files (files, logs, EVTX, exports, ransomware and
external events) write a chain-of-custody manifest and run record by default.
Use `--no-manifest` to skip it, `--timeline` / `--plaso` to export a chronology:

```bash
vindex scan --config config.yaml --db-uri "sqlite:///target.db" --no-manifest
vindex scan --config config.yaml --evtx "/evidence/*.evtx" --timeline timeline.csv
vindex scan --config config.yaml --evtx "/evidence/*.evtx" --plaso plaso.csv
```

## Version

```bash
vindex version
```

## Output formats

Pass `--output TYPE[:PATH]` more than once, or list handlers under
`output.handlers`, to write several formats in one run:

```bash
vindex scan --config config.yaml \
    --output jsonl:results/scan.jsonl \
    --output sarif:results/scan.sarif \
    --output console
```

| `type` | Behaviour |
|--------|-----------|
| `jsonl` | One JSON object per match, streamed and flushed per line |
| `csv` | Complete, streamed one row per finding |
| `sarif` | SARIF 2.1.0 log written when the scan finishes |
| `console` | Rich-formatted matches plus a per-table summary |
| `html` | Self-contained, filterable report written when the scan finishes |
| `table` | Matches inserted into a SQLite `scan_results` table (needs a database) |
| `sqlite` | Unified output DB (`path`): findings, IOCs, timeline, checkpoints, file cache, pseudo mappings and scan history. Added automatically when no `sqlite` handler is configured (`~/.local/vindex/vindex_output.sqlite` by default) |

Every JSONL line carries `rule_id`, `rule_type` (`YARA`, `SIGMA_MEMORY`,
`DSL`, `PYTHON`, `IOC`, `DB_OBJECT`, `CORRELATION`, `SCENARIO`, `RANSOMWARE`,
`EXTERNAL`, `ANOMALY`; `SIGMA_SQL` is a reserved legacy value), `rule_name`,
`severity`, `tags`, `meta`, `matched_data`, `row_pk`, `table` and an ISO-8601
`timestamp`. For the `files` and `logs` modules, `table` is the file path and
`row_pk` is the line number (logs) or the SHA-256 (files). With no handler
configured, scan defaults write `<output_dir>/scan_<ts>.{html,jsonl,csv}`
(default `~/.local/vindex/results`).

## Environment variables

Settings resolve in this order: defaults → `VINDEX_*` environment variables
(and a `.env` file in the working directory) → the YAML config → CLI flags.
Inside the YAML file, `${ENV:VAR}` is expanded from the environment before
validation (a missing variable becomes an empty string). `VINDEX_*` overrides a
top-level section with a JSON value (for example
`VINDEX_LOGGING='{"level":"DEBUG"}'`); flattened names such as
`VINDEX_LOG_LEVEL` are not supported.

```bash
export DB_PASSWORD="s3cret"          # referenced as ${ENV:DB_PASSWORD} in YAML
export ABUSECH_AUTH_KEY="your-key"   # required by the urlhaus/threatfox feeds
vindex scan --config config.yaml
```

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | Success |
| `1` | Runtime error (configuration, connection, authentication, update failure) |
| `2` | Usage error (invalid option value, unknown feed/kind) |
| `130` | Interrupted by the user (Ctrl-C) |

## Troubleshooting

- **`No database.uri or database.type configured`** — set `database.uri` or pass `--db-uri`.
- **Authentication failed** — credentials are reported verbatim and exit 1; keep the password in `${ENV:VAR}`.
- **Sigma push-down not used** — it requires Sigma as the only engine and all rules translatable; otherwise use `sigma_mode: memory`.
- **A pack rule never matches** — its columns are absent from the table; verify with `vindex list-tables`.
- **Keyed feeds skipped** — set `ABUSECH_AUTH_KEY` or pass `--abusech-key`.
- **Resume does nothing** — reuse the same `scan.scan_id` with `scan.resume: true` (or `--resume`); check `vindex checkpoint list`.
- **A rule fails to compile** — run `vindex test-rules --rules-dir <dir>` for the exact error.
