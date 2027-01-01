# Vindex

<p align="center">
  <img src="assets/vindex-logo.svg" alt="Vindex — DFIR scanner with Sigma, YARA, and IOC support" width="420">
</p>

> ⚠️ **Work in Progress** — This project is under active development. APIs, CLI, configuration, and rule sets may change between releases. Use with caution in production environments.

**DFIR scanner for incident response** — inspect database contents against
YARA rules, Sigma rules, custom DSL rules, Python callables and indicator
feeds (IOC), without wiping or "condemning" the evidence first.

> **Name origin.** In archaic Roman law the *vindex* was not a passive figure:
> they physically intervened to stop forced execution, contested the claim and
> personally assumed the burden of procedural verification. Transposed to DFIR:
> when a database or web application is under suspicion of compromise, Vindex
> inspects tables and stored evidence with objective rules to separate the
> legitimate from the illicit.

---

## Table of contents

- [Features](#features)
- [Installation](#installation)
- [Quick start](#quick-start)
- [CLI reference](#cli-reference)
- [Rule engines](#rule-engines)
- [File, log and EVTX scanning](#file-log-and-evtx-scanning)
- [Correlation scenarios](#correlation-scenarios)
- [IOC feeds and matching](#ioc-feeds)
- [Updating rules from upstream](#updating-rules-from-upstream)
- [Resume and checkpoints](#resume-and-checkpoints)
- [Chain of custody and timelines](#chain-of-custody-and-timelines)
- [Reports, scans and cleanup](#reports-scans-and-cleanup)
- [Configuration](#configuration)
- [Output formats](#output-formats)
- [Environment variables](#environment-variables)
- [Exit codes](#exit-codes)
- [Architecture](#architecture)
- [Development](#development)
- [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes)
- [License](#license)

---

## Features

| Area | What you get |
|------|--------------|
| Modules | SQL databases, file systems and log files, independently or together (`sql`, `files`, `logs`) |
| Databases | SQLite (built in), MySQL (asyncmy) and PostgreSQL (asyncpg), included in the default install |
| Rule engines | YARA, Sigma (in-memory evaluation), JSON/YAML DSL, restricted Python |
| IOCs | CSV, MISP JSON, STIX2 bundles; exact hashes, IP/CIDR in text, Aho-Corasick substring matching |
| IOC feeds | `vindex update --only all` pulls URLhaus, ThreatFox, TweetFeed, C2IntelFeeds, ET, Spamhaus, OpenPhish and normalises them |
| Rule updates | `vindex update --only all` refreshes the official *YARA-Rules* and *SigmaHQ* sets, standard APT/IOC sources and IOC feeds in one run |
| Detection packs | Bundled internal packs (`vindex/data/rules/internal/`) ship curated database post-exploitation rules (db, generic, Joomla/JCE, WordPress, Drupal, Magento, PrestaShop, Moodle, phpMyAdmin, web logs) and are loaded by default |
| Correlation | Read-only SQL scenarios join tables (WordPress/Joomla/Magento/PrestaShop/Moodle/Drupal administrator accounts, persistence checks, MySQL triggers), with custom inline or YAML hunts |
| Scale | Per-table workers (one connection each), configurable batching, streamed rows and Sigma SQL push-down |
| Resilience | SQLite checkpoints, `--resume` to continue an interrupted scan |
| Forensics | Chain-of-custody manifest + run record for scanned input files, Timesketch / plaso timeline export, quarantine/eradication via `vindex clean` |
| Output | JSONL, CSV, SARIF 2.1.0, HTML report, console and results-table writers, combinable; `vindex report` regenerates them from the output DB |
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

Supported platforms are Linux, Windows and macOS. `yara-python` ships wheels
for CPython 3.11–3.13 on Linux and Windows and for macOS (x86_64 10.13+,
arm64 11+); pip selects the 4.5.2 universal2/x86_64 wheel when the 4.5.4 wheel
requires macOS 14. `yara-x` ships wheels for macOS 14+, manylinux 2.28
x86_64/aarch64 and Windows amd64/arm64; on other targets pip builds it from
source and needs a Rust toolchain.
The BSD family needs a source build (see below).

Install (every backend is included by default: SQLite, YARA with both
`yara-python` and `yara-x`, DSL/Python and Sigma rules, EVTX parsing with
`python-evtx`, MySQL, PostgreSQL, STIX2, fast IOC matching):

```bash
pip install .
```

Releases are published to PyPI as `vindex-dfir`. Install a released version:

```bash
pip install vindex-dfir
```

For development (editable install plus pytest, ruff and mypy):

```bash
pip install -e ".[dev]"
```

| Platform | Binary wheels | Notes |
|---|---|---|
| Linux | yes | manylinux x86_64/aarch64/i686 |
| Windows | yes | win_amd64/win32 |
| macOS | yes | x86_64 10.13+, arm64 11+; 4.5.4 for macOS 14+, 4.5.2 universal2 fallback for older releases |
| FreeBSD / OpenBSD | no | source build: Rust (pydantic-core, yara-x) + C compiler/OpenSSL; `yara-python` supports these targets in its build script |
| NetBSD | no | source build, not tested in CI |

BSD is not part of the CI matrix yet. The Vindex code itself uses only portable
Python APIs (no Linux-specific syscalls); the blockers are third-party binary
wheels.

### 3. Verify

```bash
vindex version
vindex --help
```

Deactivate the environment with `deactivate` when done. To recreate it later,
delete `.venv/` and repeat the steps above.

### Upgrading

Updates in a source checkout do **not** reach an existing install until it is
rebuilt. After `git pull`, reinstall with a single command:

```bash
git pull
vindex upgrade          # detects the install source, git-pulls and reinstalls
vindex upgrade --check  # show the exact command without running it
```

`vindex upgrade` reads pip's `direct_url.json` to find where Vindex came from
(PyPI, a git URL, a local checkout, or an editable install), optionally runs
`git pull --ff-only`, then reruns `pip install`.

You do **not** need to activate the venv first: when Vindex runs outside a
virtualenv, `vindex upgrade` looks for a project `.venv`/`venv`/`env` (walking
up from the current directory, or `VIRTUAL_ENV`), and installs into that
interpreter instead of the system Python. Pass `--python .venv/bin/python` to
force a target, or `--no-venv` to disable auto-detection.

On an externally-managed system Python (PEP 668), if no venv is found, the
command refuses with a clear message instead of failing inside pip; use
`--break-system-packages` to override. Other flags: `--source PATH|git+URL|SPEC`,
`--no-deps` (faster, keeps dependencies), `--editable/--no-editable`,
`--no-pull`, `--yes`.

Manual equivalent inside the active venv (note the trailing `.`):

```bash
pip install --force-reinstall --no-deps .
```

With an **editable** install (`pip install -e .`) code changes are live already;
reinstall only if dependencies changed.

### Run without installing

```bash
python run.py --help
```

The `run.py` launcher in the project root is equivalent to the `vindex`
console script.

---

## Quick start

> **First action: run `vindex update`.** Vindex ships only the bundled internal
> packs (`vindex/data/rules/internal/`, copied to `~/.local/vindex/internal/` by
> `vindex update`); the bulk of the YARA, Sigma and IOC rule sets is downloaded.
> Run `vindex update` once after installing — otherwise the `rules/external/`
> directories are empty and scans find almost nothing.

```bash
# 1. Generate a configuration file
vindex init-config --out config.yaml

# 2. Download the official rule sets and IOC feeds (required before scanning)
vindex update

# 3. Inspect what would be scanned
vindex scan --config config.yaml --db-uri "sqlite:///target.db" --dry-run

# 4. Scan
vindex scan --config config.yaml --db-uri "sqlite:///target.db" \
    --output jsonl:results/scan.jsonl --output console
```

A minimal configuration (rule directories keep their defaults: the bundled
internal packs plus `rules/external/...`):

```yaml
database:
  uri: "sqlite:///target.db"

scan:
  tables: ["*"]
  exclude_tables: ["tmp_*"]
  batch_size: 10000

iocs:
  dirs: ["rules/external/iocs"]

output:
  handlers:
    - type: jsonl
      path: "results/scan.jsonl"
    - type: console
```

### Quick scans (no config file needed)

For a fast look you can scan a single target straight from the command line.
`--db-uri`, `--files`, `--logs` and `--evtx` each enable their module
automatically and do not need a configuration file (the default rule
directories are used: bundled internal packs plus `rules/external/...`, so run
`vindex update` first).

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

# Auto — give it a directory and Vindex classifies its contents
# (.evtx -> evtx, log/CSV files -> logs, everything else -> files)
vindex scan --auto /evidence
vindex scan --auto /evidence --dry-run   # preview classification
```

Auto-detection works on file/directory targets only; databases still need an
explicit `--db-uri`. Ransom notes and encrypted-file suffixes found in the
target trees automatically enable the ransomware pass on those trees. Combine
it with `--modules` to restrict the routing (e.g. `--modules logs --auto
/evidence`).

Combine modules in one run with repeated flags, e.g.
`vindex scan --db-uri "sqlite:///target.db" --files /var/www/html --logs /var/log/httpd`.
For everything else (tables, batch size, workers, outputs, resume) use a
config file as shown above.

---

## CLI reference

| Command | Purpose |
|---------|---------|
| `vindex scan` | Scan database contents, files and/or logs against rules and IOCs |
| `vindex logins <paths...>` | Extract admin, VPN and system login events from logs on demand (no rules) and optionally write a standalone HTML/CSV/JSON report |
| `vindex list-tables` | Show tables and columns of a database |
| `vindex test-rules` | Validate rule syntax without scanning |
| `vindex update` | Update base rules, extra sources and IOC feeds (`--only base\|sources\|feeds\|emergency\|all`) |
| `vindex scenarios` | List correlation scenarios (`--check` validates their SQL) |
| `vindex scans list` / `show` / `rm` / `diff` | Inspect or manage scans recorded in the unified output DB (`--db-path`, `--scan-id`, `--format`) |
| `vindex checkpoint list` / `rm <scan_id>` | List or clear resumable checkpoints |
| `vindex clean list` | List quarantined items |
| `vindex clean cleanup` | Remove old quarantine entries (`--retention-days`) |
| `vindex clean run` | Build and execute a cleanup plan from scan results (`--scan-id`, `--results`, `--action`, `--dry-run`, `--yes`, `--skip-backup`) |
| `vindex ai decode <scan_id>` | Restore original values in an AI response using mappings in the unified output DB (legacy `--mapping` file still accepted) |
| `vindex ai encode <scan_id>` | Pseudonymize a scan's findings using mappings in the unified output DB |
| `vindex ai export <scan_id>` | Build a compact anonymized JSON/Markdown LLM triage packet (token-budgeted) from a scan |
| `vindex report html <scan_id>` | Render a self-contained, filterable HTML report from the output DB using the same rich renderer as live scan HTML output |
| `vindex report csv <scan_id>` / `vindex report json <scan_id>` | Export scan findings as CSV / structured JSON report |
| `vindex report timeline <scan_id>` | Export timeline events as a Timesketch-compatible CSV |
| `vindex report plaso <scan_id>` | Export timeline events as a plaso log2timeline (L2T) CSV |
| `vindex report ioc <scan_id>` | Export containment IOCs (attackers, webshell hashes, C2 domains) as CSV, STIX2 or firewall blocklist |
| `vindex init-config` | Write a starter configuration file |
| `vindex upgrade` | Reinstall Vindex from its install source (PyPI, git or local checkout) |
| `vindex version` | Print the version |

The former `update-rules` and `update-iocs` commands are folded into `vindex update` as hidden deprecated flags (`--kind`, `--feed`, `--dest`, `--yara-dest`, `--sigma-dest`, `--yara-url`, `--sigma-url`, `--list-feeds`) accepted for backward compatibility. They only map to `--only` (or print a warning); `--feed` does not select individual feeds — configure `update.feeds` in the YAML file.

Useful `scan` options:

| Option | Description |
|--------|-------------|
| `-c, --config` | YAML configuration file |
| `--persistent / --no-persistent` | Use `~/.config/vindex` + `~/.local/vindex` definitions (default on) |
| `--db-uri` | Override `database.uri` |
| `--modules` | `sql`, `files`, `logs`, `evtx` (comma-separated) |
| `--internal / --internal-network CIDR` | Internal/NAT ranges treated as local by Sigma filters/exports (repeatable or comma-separated; overrides `network.internal`) |
| `--auto PATH` | Auto-classify files/directories into evtx, logs and files, enabling ransomware detection when indicators are found (repeatable; not for databases) |
| `--tables` / `--exclude-tables` | Comma-separated table patterns |
| `--files` / `--files-exclude` | File paths to scan / exclude globs |
| `--files-max-size` / `--files-yara-timeout` | File size limit and per-file YARA timeout |
| `--files-follow-symlinks` / `--files-yara-fast` | Follow symlinks; fast YARA mode (boolean flags) |
| `--logs` / `--logs-exclude` / `--logs-format` / `--logs-sigma-dirs` | Log paths, excludes, format override and Sigma dirs |
| `--evtx` / `--evtx-exclude` / `--since` / `--until` | EVTX paths, excludes and time window |
| `--ransomware` | Directory tree to inspect for ransom notes/encrypted suffixes |
| `--exports` | CSV/`key=value` network/auth export for informational context |
| `--external-events` | Wazuh/Elastic/Hayabusa export to reconcile against EVTX |
| `--timeline` / `--timeline-scope` / `--plaso` | Export a Timesketch / plaso timeline CSV |
| `--no-manifest` | Skip the chain-of-custody manifest and run record |
| `--batch-size` | Rows per batch (default `10000`) |
| `--workers` | Parallel table workers (default auto = min(8, cpu_count)) |
| `--resume / --no-resume` | Resume from the last checkpoint |
| `--yara-engine` | `auto` \| `yara-python` \| `yara-x` |
| `--output TYPE[:PATH]` | Repeatable output handler; merges with the configured handlers by type (prefix `@type` to replace a single handler) |
| `--output-replace` | Replace configured handlers with the CLI ones |
| `--ai-report / --no-ai-report` / `--ai-suffix` | Enable pseudonymized `.ai.*` dual output and set its suffix |
| `--no-cache` | Ignore the compiled-rule cache |
| `--dry-run` | Print the scan plan and exit |
| `-v, --verbose` | Show per-rule skip details and one progress line per file |

Global options accepted by every command: `--no-banner`, `--full-banner`,
`--version / -V`.

---

## Rule engines

### YARA

Rule files with `.yar`/`.yara` extension in `rules.yara_dirs` are compiled; the
`sql` module applies the effective database set (`rules.yara_db_full: true` by
default = the whole `rules.yara_dirs` set) to `BINARY`, `TEXT` and `JSON`
columns. Blobs larger than `scan.yara_max_blob_size` (64 MB by default) are
skipped; `0` disables the limit.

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

Two engines are available (`scan.yara_engine` or `--yara-engine`):

| Value | Behaviour |
| --- | --- |
| `auto` | Default. Hybrid: YARA-X compiles the rules it accepts; files it rejects (YARA-X is stricter than legacy YARA) are compiled with `yara-python`, so no rule is lost. |
| `yara-python` | The legacy C engine only, unchanged behaviour. |
| `yara-x` | VirusTotal's Rust engine only. Faster on complex/regex rules, stricter syntax, native compiled-rule serialization. An unsupported rule is an error. |

```yaml
scan:
  yara_engine: auto      # default
```

`yara-x` is installed by default. Its wheels cover macOS 14+, manylinux 2.28
x86_64/aarch64 and Windows amd64/arm64; on other targets pip builds it from
source and needs a Rust toolchain (see the platform table above). If it is
missing at runtime, `auto` falls back to `yara-python`.

On the public corpora (signature-base, Trellix, ESET) all rule files compile
with YARA-X; the fallback exists for private rule sets that use legacy-only
constructs.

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

Rules downloaded with `vindex update` are used as-is; no conversion is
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

Vindex bundles a versioned, curated rule set for **database contents** in
`vindex/data/rules/internal/` (copied to `~/.local/vindex/internal/` by
`vindex update`). It covers what official host rules cannot see: rogue CMS
configuration, injected content, stored web shells, credentials and attack
artifacts.

| Pack | Highlights |
|---|---|
| `db` | generic code-in-database checks: web shells, obfuscation, upload profiles, account anomalies, black-SEO spam |
| `generic` | web shell markers, obfuscated JavaScript, SQL injection fragments, reverse shells, API/private keys (redacted), foreign-script homoglyphs, PHP object injection |
| `joomla` | CVE-2026-48907: vulnerable JCE versions, PHP-upload profiles, generated profile names, injected article content |
| `wordpress` | `siteurl`/`home` hijack, `default_role=administrator`, web shells in `active_plugins`, injected post content |
| `drupal` | injected body content and PHP input filter enabled |
| `magento`, `prestashop`, `moodle` | store URL and configuration hijack, script injection |
| `phpmyadmin` | `pma__history` SQL writing files or enabling server-side execution |
| `web-logs` | Log4Shell, traversal, SQLi in request targets or User-Agent (high; critical on successful GET >=100 KB; 404 excluded), webshell probes and scanner user agents in log tables |

The bundled directories are already part of the default `rules.sigma_dirs`,
`rules.python_dirs`, `logs.sigma_dirs` and `scenarios.dirs`, so no extra
configuration is needed. `rules.python_dirs` defaults to the bundled database
packs; if you override a rule list, add the bundled paths back explicitly
(`~/.local/vindex/internal/<pack>` in persistent mode or
`vindex/data/rules/internal/<pack>` from the source tree). Use
`sigma_mode: memory` when a database pack rule is not SQL-translatable; the
push-down optimiser only engages when every active Sigma rule is translatable.

Rules whose columns are missing from a table do not match, so a full database
scan is safe. See `vindex/data/rules/internal/README.md` for the full catalog,
false-positive notes and the interpretation guidance.

### File, log and EVTX scanning

Files, logs and EVTX are independent modules; a database is not required:

```bash
vindex scan --config config.yaml --modules files --files /var/www
vindex scan --config config.yaml --modules logs --logs "/var/log/nginx/*.log*"
vindex scan --config config.yaml --modules evtx --evtx "/evidence/*.evtx"
vindex scan --config config.yaml --modules sql,files,logs,evtx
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
  # Sigma directory in persistent mode); override only to add/replace dirs.
evtx:
  paths: ["/evidence/*.evtx"]
  extra_sigma_dirs: []       # added to rules.sigma_dirs for EVTX
  yara_dirs: []              # opt-in YARA on record XML (disabled by default)
```

File scanning applies YARA, sha256/sha1/md5, filename and text IOCs. ZIP/JAR/OOXML
members are also evaluated in memory with bounded depth/size, and IOC matching
skips incidental textual hits in vendor/documentation/comment locations while
always keeping hash matches. Log
scanning parses Apache/Nginx combined, JSON, syslog, `key=value`, raw lines and
CSV (`.csv`/`.tsv`, also `.gz`; the schema is configurable — delimiter, quote
char, header/columns, encoding, JSON-cell flattening, explicit column→field
mapping and custom aliases — while optional built-in conveniences expose dotted
header leaves and canonical firewall/EDR aliases such as `srcip → src_ip`,
`dstport → dst_port`), evaluates Sigma rules (default: the bundled `web-logs`
pack, in persistent mode `~/.local/vindex/internal/web-logs`) and matches IOCs
on every line, including
IPv4/IPv6/CIDR indicators and `user_agent` entries.
Findings include the path and, for logs, the line number. `.gz` logs are read
transparently.

EVTX scanning parses Windows Event Log records with `python-evtx`, flattens
them to Sigma fields (`EventID`, `Channel`, `Computer`, `EventData`/`UserData`
values) and evaluates the Windows Sigma rules from the shared
`rules.sigma_dirs` (filtered by `service`/`channel` and category; additional
EVTX-only directories can be listed in `evtx.extra_sigma_dirs`), YARA rules on
the record XML (log-oriented `LOG_*`/`EVTX_*` rules from `rules.yara_dirs` are
applied automatically via `evtx.auto_log_yara`, enabled by default; list extra
directories in `evtx.yara_dirs`) and IOCs. Findings carry the file path and
`record_number` in `meta`/`matched_data`. With `scan.use_processes: true`,
EVTX scanning uses worker processes and splits large files along 64 KB chunks.

### Correlation scenarios

`vindex/data/rules/internal/scenarios/` contains read-only SQL joins for
questions a per-row rule cannot answer, such as "which administrator accounts
exist?" (users joined with user metadata, Joomla Super Users, password-hash
clones, timestamp tampering) or "which MySQL triggers touch auth/config
tables?". Table aliases match any prefix, so the same scenario works with
different prefixes. The bundled scenarios are loaded by default; custom hunts
can be inline in the configuration or dropped in `scenarios.dirs`:

```yaml
scenarios:
  enabled: true
  # dirs defaults to the bundled scenarios (in persistent mode ~/.local/vindex/internal/scenarios)
  inline:
    - name: Admin with external email
      severity: HIGH
      tables:
        users: users
      query: |
        SELECT id, email FROM {users} WHERE email LIKE '%@example.test'
```

Only a single `SELECT`/`WITH` statement is accepted, and write/DDL/file
keywords are rejected. A scenario whose tables are missing is skipped.

### IOC feeds

`vindex update --only feeds` downloads and normalises public feeds into the CSV schema
used by the IOC loader:

```bash
vindex update --only feeds
```

The feed set is configured in `update.feeds` (defaults: `tweetfeed`,
`c2intel-domains`, `c2intel-ips`, `et-compromised`, `spamhaus-drop`,
`openphish`; `feodo` is also available). `urlhaus` and `threatfox` need a free
abuse.ch Auth-Key (`ABUSECH_AUTH_KEY`), required for file exports since October
2026. `vindex update --list` and `--dry-run` are handled by the repo-local
update path: with the default persistent install pass `--no-persistent` to
preview/list without installing.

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

Reverse IOCs (allowlist) suppress known-benign indicators: set
`iocs.whitelist` (inline, e.g. `["10.0.0.5", "domain:corp.example"]`),
`iocs.whitelist_files` (CSV in the same schema, MISP/STIX, or plain text one
indicator per line) or `iocs.whitelist_dirs`. In persistent mode
`~/.local/vindex/whitelist` is loaded automatically. IOC matching is always
performed on EVTX records; use the allowlist to exclude false positives.

---

## Updating rules from upstream

```bash
vindex update --only base
vindex update --only sources
vindex update --only all   # default: base + sources + feeds
```

Defaults point at the official archives:

- `https://github.com/Yara-Rules/rules`
- `https://github.com/SigmaHQ/sigma`
- `https://github.com/Yamato-Security/hayabusa-rules`

Archives are extracted, nested directories flattened, and Sigma's `rules/`
folder promoted to the destination root. `rules-emerging-threats` and
`rules-threat-hunting` are kept as separate directories.

### Unified update

```bash
vindex update --only all         # rules + extra sources + IOC feeds
vindex update --config config.yaml
vindex update --only sources
vindex update --only feeds
vindex update --only emergency   # sources + feeds only, skip base archives
vindex update --list
```

`vindex update --only all` is the one-command refresh: YARA-Rules, SigmaHQ,
Hayabusa-rules, the extra APT sources and every IOC feed. By default they are
installed in the persistent layout under `~/.local/vindex/`; pass
`--no-persistent` to write into the repository's `rules/external/` directories.
`vindex update --only base` only downloads the base YARA, Sigma and Hayabusa
archives.

The default sources are signature-base (YARA and C2 IOCs), Trellix YARA, ESET
YARA, Citizen Lab YARA (CC BY 4.0), bartblaze YARA, ReversingLabs YARA,
YARA-Forge core, Blocklist Project ransomware domains, Tor exit nodes and the
mthcht awesome-lists (Tor, sinkholed and dyndns domains).
User entries under `update.sources` are appended; `standard_sources: false`
disables the built-in set.

---

## Resume and checkpoints

Every table's progress is stored in the unified SQLite output DB
(`~/.local/vindex/vindex_output.sqlite` by default, or the path configured on
the `sqlite` output handler). To continue an interrupted scan, keep the same
`scan.scan_id` and enable resume:

```yaml
scan:
  scan_id: "case-2026-001"
  resume: true
```

Inspect or clear stored progress:

```bash
vindex checkpoint list
vindex checkpoint rm case-2026-001
```

---

## Chain of custody and timelines

Scans that process input files (files, logs, EVTX, exports, ransomware and
external events) write a chain-of-custody record by default:
`scan_<ts>.manifest.csv` (each input file with its SHA-256, size, mtime and
what the scan did with it) and `scan_<ts>.custody.json` (tool version, host,
command line, configuration digest and the hash of every output). A
database-only scan has no input files, so no manifest is written. Skip it with
`--no-manifest`; set `custody.dir` to choose the directory.

A chronological export of parsed events is available but off by default:

```bash
vindex scan --config config.yaml --evtx "/evidence/*.evtx" --timeline timeline.csv
vindex scan --config config.yaml --evtx "/evidence/*.evtx" --plaso plaso.csv
```

The `timeline` CSV uses Timesketch-compatible columns; `plaso` exports the same
timeline in the plaso log2timeline (L2T) format.

---

## Reports, scans and cleanup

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

Inspect or manage recorded scans, and quarantine/eradicate matched items:

```bash
vindex scans list                       # --scan-id, --format json
vindex scans show <scan_id>
vindex scans rm <scan_id> --yes
vindex scans diff <id_a> <id_b>

vindex clean list                       # --scan-id, --format json
vindex clean cleanup --retention-days 30
vindex clean run --scan-id <id> --action quarantine --dry-run
```

`clean run` backs up and hashes an item before any destructive action unless
`--skip-backup` is set; settings live in the `clean` configuration section.

### On-demand login extraction

`vindex logins` extracts authentication events from logs without evaluating
Sigma/YARA/IOC rules, so you can review who logged in where even when no rule
matches:

```bash
vindex logins /var/log/auth.log /evidence/firewall.log
vindex logins /evidence/fortigate.log --kind vpn --status failure,success
vindex logins /evidence/logs --since 2026-12-01 --output logins.html
vindex logins /evidence/fw.csv --report-format json --output logins.json
```

Each event is normalized to a category (`admin`, `vpn` or `system`), status
(`success`, `failure` or `logout`), account, source address, host, service,
method, product, event name and evidence locator (`file:line`). Built-in
extractors cover:

- firewall admin/VPN logs (FortiGate KV/CSV, Check Point, Cisco ASA/FTD,
  pfSense/OPNsense web UI, Palo Alto/GlobalProtect) and generic firewall
  exports;
- OpenVPN and Linux authentication logs (sshd, PAM, `login`, `su`, dropbear,
  `systemd-logind`, auditd `USER_LOGIN`/`USER_AUTH`);
- generic JSON/CSV/KV exports with login fields;
- Windows EVTX logon events (`4624`/`4625`/`4634`/`4647`/`4648`/`4776`,
  RDP session events).

Paths can be files, directories (walked recursively; symlinked directories are
not followed), globs, gzip logs and CSV/TSV exports. With `--format auto` each
file is recognized automatically: EVTX by extension or magic header,
CSV/TSV (including `.gz`) by extension, and all other text logs line by line;
`--exclude` skips matching paths. `--kind`, `--status`, `--since`/`--until`
filter the results.

The optional `--output` report is standalone: `html` is a self-contained
filterable report (accounts, events, top sources), `csv` and `json` carry every
extracted event plus the summary. `--max-events` caps only the HTML event table
(default 5000; `0` = unlimited).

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

Beyond connection and rule settings, the configuration covers the file/log/EVTX
modules, `ransomware`, `custody` (chain-of-custody manifest), `timeline`/`plaso`
(event exports), `exports`, `network`/`suppress` (client tuning), `clean`
(quarantine and recovery) and `pseudonymization`. See
[`docs/configuration.md`](docs/configuration.md) for the full reference.

---

## Output formats

Multiple handlers can run at once with `--output TYPE[:PATH]` (repeatable) or
`output.handlers` in the configuration. Every handler receives every match as
soon as it is found.

| Handler | `type` | Notes |
|---------|--------|-------|
| JSONL | `jsonl` | One JSON object per match, streamed and flushed per line |
| CSV | `csv` | Complete, streamed one row per finding |
| SARIF | `sarif` | SARIF 2.1.0 log written on completion |
| Console | `console` | Rich-formatted matches and a per-table summary |
| HTML | `html` | Self-contained, filterable report (offline, no external assets) |
| SQLite | `sqlite` | Unified output DB: findings, IOCs, timeline, checkpoints, file cache, pseudo mappings and scan history (added automatically when absent) |
| Table | `table` | Matches inserted into a `scan_results` table (SQLite only) |

### JSONL schema

Each line is one match:

```json
{
  "rule_id": "sigma:vindex/data/rules/internal/generic/webshell_in_database.yml",
  "rule_type": "SIGMA_MEMORY",
  "rule_name": "Web Shell Marker In Database",
  "severity": "CRITICAL",
  "tags": ["attack.t1505.003"],
  "meta": {"module": "sql", "source": "…"},
  "matched_data": {"post_content": "…"},
  "row_pk": 42,
  "table": "app_posts",
  "timestamp": "2026-12-02T09:15:00+00:00"
}
```

`rule_type` is one of `YARA`, `SIGMA_MEMORY`, `DSL`, `PYTHON`, `IOC`,
`DB_OBJECT`, `CORRELATION`, `SCENARIO`, `RANSOMWARE`, `EXTERNAL`, `ANOMALY`
(`SIGMA_SQL` is a reserved legacy value). For the `files` and `logs` modules,
`table` carries the file path,
`row_pk` the line number (logs) or the SHA-256 (files), and `meta` includes
`file`, `line`/`size` and `sha256`. `secrets_in_values` rules redact the
matched secret and report only a four-character preview.

### SARIF

A single SARIF 2.1.0 `runs[0]` is produced: each distinct `rule_id` becomes a
rule descriptor and each match a result. Severity maps to SARIF levels
(`CRITICAL`/`HIGH` → `error`, `MEDIUM` → `warning`, `LOW`/`INFO` → `note`).
`artifactLocation.uri` is the table name (or file path), and `row_pk` is kept
in `properties`.

### Table handler

Inserts matches into a SQLite table (default `scan_results`, configurable with
`table:`). Columns: `id`, `scan_id`, `rule_id`, `rule_type`, `rule_name`,
`severity`, `tags`, `matched_data`, `row_pk`, `table_name`, `timestamp`,
`source`. It requires a database connection and uses its own connection so the
worker pool never shares it.

```yaml
output:
  handlers:
    - type: table
      database_uri: "sqlite:///results.db"
      table: "scan_results"
```

### HTML report

The `html` handler writes a single self-contained `.html` file that opens offline
(no CDN, web fonts, or build step), so it is safe on an air-gapped workstation.
It is an independent design inspired by common forensic "lite" reports, but
oriented to DFIR review and third-party verification:

- Summary cards: total findings plus counts per severity.
- **Coverage and impact**: items scanned (files + tables + log files), files,
  tables, total table columns, data volume, duration and throughput, findings
  by origin and rule type, affected tables/files, and the top firing rules.
  These counters come from the scan itself, so the report is self-evidencing
  even when the finding list is empty.
- **Evidence is the result of the locator**: each finding has a *How to find it*
  panel (the reproducible locator — a ready-to-run `SELECT * FROM \`table\` WHERE \`pk\` = …`
  with schema and composite keys, or the `path:line` + SHA-256 for files/logs)
  and an *Evidence* panel showing the **result of that locator** — the actual
  detected row/data, not the rule's own metadata.
- **Noise reduction**: repeated log findings are grouped per rule and client
  (or per source file when the line has no client address), and file findings
  are grouped when the same SHA-256 appears in several paths. Each group shows
  the total count, distinct targets, the top targets and a few sample lines;
  the JSONL, CSV and SARIF outputs keep every individual finding.
- **Review workflow**: findings and entities can be viewed separately; filters
  cover severity, module/origin, rule, triage state and free-text search
  (`/`), with sort, pin/reset and *Crit + High* shortcuts. Each finding can be
  marked flagged/reviewed/false-positive and exported as CSV (*Export Flagged*,
  *Export CSV*, *Export entities CSV*). An *Exclude rules* drawer (searchable)
  excludes rules from the view and offers IOC exclusion checkboxes, *Copy
  whitelist CSV* and *Restore all*. Entity view groups findings by IP, file,
  table or user.
- **Closed by default**: every collapsible panel starts closed, with an
  *Open all / Close all* control to expand them in one click; summary sections
  are collapsible and a light/dark theme toggle is included.
- **Readable without JavaScript**: findings, locators and evidence are rendered
  server-side. Filtering, triage, exclusions and CSV export are progressive
  enhancement.

```yaml
output:
  handlers:
    - type: html
      path: "results/scan_${TIMESTAMP}.html"
      max_findings: 2000      # cap rendered findings (most severe); 0 = all
```

The HTML is a compact human summary: by default it renders the 2000 most severe
findings (with a banner when more were omitted) and clips oversized values, so
the file stays small even on scans with tens of thousands of matches. All
findings are always available in full in the `jsonl` and `csv` outputs. Set
`max_findings: 0` to render every finding in the HTML (larger file, bounded by
the row clipping).

When no output handler is configured, Vindex writes
`<output.output_dir>/scan_<timestamp>.html` (default
`~/.local/vindex/results`) **plus** complete `scan_<timestamp>.jsonl` and
`scan_<timestamp>.csv` streams in the same directory, so the full result set is
always produced. A `sqlite` handler is also added automatically when missing.

The report is written once at the end of the scan (like the `sarif` handler).
Only a bounded set of database rows is retained for rendering, so memory does
not grow with the number of findings; summary counters remain exact.

---

## Environment variables

Configuration is layered: built-in defaults → `VINDEX_*` environment variables
→ the YAML file → CLI flags. `${ENV:VAR}` placeholders in the YAML file are
expanded from the environment before validation.

| Variable / placeholder | Effect |
|------------------------|--------|
| `${ENV:VAR}` in YAML | Replaced with the value of `VAR`; a missing variable becomes an empty string |
| `VINDEX_*` | Overrides a top-level section with a JSON value (e.g. `VINDEX_LOGGING='{"level":"DEBUG"}'`, `VINDEX_SCAN='{"batch_size":5000}'`); flattened names such as `VINDEX_LOG_LEVEL` are not supported. A `.env` file in the working directory is read automatically |
| `ABUSECH_AUTH_KEY` | Free abuse.ch Auth-Key required by the `urlhaus` and `threatfox` feeds (or pass `--abusech-key`) |

Keep secrets out of the YAML file:

```yaml
database:
  uri: "postgresql://vindex:${ENV:DB_PASSWORD}@db.internal/app"
```

Credentials are never logged.

---

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | Success |
| `1` | Runtime error (configuration, connection, authentication, update failure) |
| `2` | Usage error (invalid option value, unknown feed/kind) |
| `130` | Interrupted by the user (Ctrl-C) |

---

## Architecture

```
vindex/
├── run.py                 # CLI launcher (root)
├── config.example.yaml    # Annotated starter configuration
├── vindex/
│   ├── cli.py             # Typer commands
│   ├── config.py          # Pydantic settings + env interpolation + standard sources
│   ├── models.py          # RuleMatch, RowBatch, TableSpec, ScanResult, ColumnInfo
│   ├── exceptions.py      # VindexError hierarchy
│   ├── scenarios.py       # Read-only SQL correlation engine + loader
│   ├── updater.py         # Unified `vindex update` runner
│   ├── upgrade.py         # `vindex upgrade` reinstall helper
│   ├── persistent.py      # Persistent install layout (~/.local/vindex)
│   ├── branding.py        # Startup banner
│   ├── progress.py        # Progress reporting
│   ├── log.py             # Logging setup
│   ├── core/
│   │   ├── scanner.py     # Orchestration, batching, concurrency, push-down
│   │   ├── file_scanner.py# Filesystem module (YARA, hashes, IOC)
│   │   ├── log_scanner.py # Log module (Sigma in memory, IOC)
│   │   ├── logparse.py    # Apache/Nginx/JSON/syslog/kv/raw parsers
│   │   ├── logsource.py   # Logsource compatibility and local-network filters
│   │   ├── logins.py      # On-demand admin/VPN/system login extraction
│   │   ├── evtx_reader.py # Windows Event Log record reader
│   │   ├── evtx_scanner.py# EVTX module (Sigma, YARA, IOC)
│   │   ├── autodetect.py  # `--auto` target classification
│   │   ├── correlation.py # DB script references ↔ file-scan evidence
│   │   ├── ransomware.py  # Ransom-note / encrypted-file inspection
│   │   ├── external_events.py # Wazuh/Elastic/Hayabusa reconciliation
│   │   ├── timeline.py    # Timesketch/plaso timeline export
│   │   ├── custody.py     # Chain-of-custody manifest and run record
│   │   ├── exports.py     # Network/auth export analysis
│   │   ├── anomalies.py   # Export anomaly detection
│   │   ├── aggregate.py   # Repeated finding aggregation
│   │   ├── suppression.py # Client allowlist/suppression rules
│   │   ├── scan_cache.py  # Per-file scan result cache
│   │   ├── engine_version.py # Engine fingerprint for cache/rules versions
│   │   ├── timewindow.py  # Time-window parsing/filtering
│   │   ├── cleaner.py     # Quarantine/recovery for `vindex clean`
│   │   └── paths.py       # Glob/path expansion with excludes
│   ├── data/rules/internal/ # Curated, versioned packs bundled in the package
│   │   ├── yara/          # Our own YARA signatures
│   │   ├── scenarios/     # Read-only SQL hunts
│   │   └── {db,generic,...}/ # Database Sigma/Python packs + web-logs
│   ├── db/                # AbstractDatabase + SQLite/MySQL/PostgreSQL adapters + objects.py
│   ├── rules/             # YARA/YARA-X, Sigma, DSL, Python engines + cache/registry/updater/prune
│   ├── ioc/               # Loaders (CSV/MISP/STIX) + Aho-Corasick matcher + feeds + export
│   ├── checkpoint/        # SQLite checkpoint store and manager
│   ├── output/            # JSONL, CSV, SARIF, HTML, console, table, sqlite handlers + reports
│   ├── pseudo/            # Pseudonymization store and generators
│   └── utils/             # Sigma field mapping
├── rules/
│   └── external/          # Everything `vindex update --no-persistent` fetches (git-ignored)
│       ├── yara/          # YARA rules
│       ├── sigma/         # SigmaHQ rules
│       ├── hayabusa/      # Hayabusa-rules trees (EVTX)
│       ├── extra/         # Extra YARA/Sigma sources
│       └── iocs/          # Normalized IOC feeds
├── tests/                 # Unit + SQLite/MySQL/PostgreSQL integration tests
└── docs/                  # Configuration, rules and usage guides
```

Scan flow:

1. load configuration (defaults → env → YAML → CLI overrides)
2. connect to the database (if the `sql` module is enabled) and discover tables
3. compile rules (with disk cache) and build IOC matchers
4. stream each table in batches across a pool of per-worker connections; run
   every eligible engine per batch; apply Sigma SQL push-down when safe
5. emit matches to all output handlers and update the checkpoint
6. run correlation scenarios, finalise outputs and print a per-table summary

---

## Development

```bash
pip install -e ".[dev]"
pytest                 # unit + integration tests (SQLite included)
ruff check vindex tests
mypy vindex            # optional static type check
```

Continuous integration runs lint, the full test suite (Python 3.11–3.13 on
Linux, Python 3.12 on Windows and macOS) and a wheel build via GitHub Actions.

---

## Troubleshooting

| Symptom | Likely cause and fix |
|---------|----------------------|
| `No database.uri or database.type configured` | Set `database.uri` (or structured fields) or pass `--db-uri`. |
| *Access denied* / *password authentication failed* | Wrong credentials; authentication failures are reported verbatim and exit with status 1. Use `${ENV:VAR}` for the password. |
| Sigma push-down never engages | Push-down requires Sigma to be the only active engine and **every** Sigma rule to be translatable. Remove other engines/dirs or set `sigma_mode: memory`. |
| A pack rule does not match | Pack rules target specific columns; a table without those columns is skipped. Confirm the table/columns with `vindex list-tables`. |
| `urlhaus`/`threatfox` skipped | Set `ABUSECH_AUTH_KEY` (free) or pass `--abusech-key`; keyed feeds are skipped with a warning when the key is absent. |
| Resume does not continue | Keep the same `scan.scan_id` and enable `scan.resume` (or `--resume`). Inspect with `vindex checkpoint list`. |
| A rule fails to compile | Unknown Sigma modifier or invalid syntax; run `vindex test-rules --rules-dir <dir>` to see the exact error. |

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
