# Rules — Vindex

Vindex evaluates rules with five engines — YARA, Sigma, DSL, Python and IOC —
and also reports derived findings (database objects, correlations, scenarios,
ransomware, exports and anomalies).

## Rule metadata and severity

Every rule reports a `severity`, one of `INFO`, `LOW`, `MEDIUM`, `HIGH`,
`CRITICAL` (default `MEDIUM` when unset). Sigma uses the rule's `level`; YARA
uses a severity tag if present, otherwise `MEDIUM`; DSL and Python set it
explicitly. Each match carries:

| Field | Meaning |
|-------|---------|
| `rule_id` | Engine-prefixed identifier (`sigma:…`, `yara:…`, `python:…`, `ioc:…`) |
| `rule_type` | `YARA`, `SIGMA_MEMORY`, `DSL`, `PYTHON`, `IOC`, `DB_OBJECT`, `CORRELATION`, `SCENARIO`, `RANSOMWARE`, `EXTERNAL`, `ANOMALY` (`SIGMA_SQL` is a reserved legacy value) |
| `rule_name` | Human-readable title |
| `severity` | `INFO` \| `LOW` \| `MEDIUM` \| `HIGH` \| `CRITICAL` |
| `tags` | Tags (e.g. ATT&CK technique IDs) |
| `matched_data` | The offending column values / file excerpt (secrets redacted) |
| `row_pk` | Primary key of the row, line number (logs) or SHA-256 (files) |
| `table` | Table name, or file path for the files/logs modules |
| `timestamp` | ISO-8601 match time (UTC) |

## YARA

Place `.yar` or `.yara` files in `rules.yara_dirs` for the `files` module and,
optionally, in `rules.yara_db_dirs` for database cells. By default the whole
`rules.yara_dirs` set is also applied to database cells (`yara_db_full: true`);
`yara_db_dirs` selects a smaller subset when full coverage is too expensive.
Rules are compiled with the selected engine (`scan.yara_engine`: `auto` by
default = hybrid YARA-X + `yara-python` fallback; see
`docs/configuration.md`) and scanned against BINARY, TEXT, and JSON columns.

Applying the full file-oriented YARA set to every database cell is the
expensive option. Two optimisations make it affordable: matching runs in worker
threads so it does not block the event loop, and identical cell values are
matched once per compiled set (text columns often repeat values). Every
affected row is still reported.

File-oriented rules expect whole files (PE/ELF headers, script structure),
while database tables typically store text fragments. A custom application that
stores whole scripts, serialized objects or binary blobs in its tables can
behave differently, which is why the full set is the default
(`yara_db_full: true`) and the subset is configurable per target. Database and
file modules run concurrently, so the DB stage overlaps the file stage instead
of adding to it. For large schemas, switch to the cheap subset:

```yaml
rules:
  yara_db_full: false
  yara_db_dirs: ["rules/external/extra/yara/signature-base/yara/webshells"]
```

or list explicit directories in `rules.yara_db_dirs`. Measure with
`time vindex scan` and choose per target.

Our own YARA rules live in the bundled `vindex/data/rules/internal/yara/` and are loaded before the
external sets (for example `php_obfuscated_loader.yar`, which detects staged
`eval(strrev(htmlspecialchars_decode(gzinflate(base64_decode(...)))))` chains
that generic webshell signatures can miss).

All rule files are bundled into a single compiled set, so each scanned file is
evaluated in one YARA pass. Companion files listed in `rules.yara_exclude`
(`utils/`, `deprecated/`, `includes/`, `index*.yar`) are not detections and are
skipped; a rule file that fails to compile is skipped individually without
affecting the rest of the set.

Large BLOBs are streamed in chunks and skipped when they exceed
`scan.yara_max_blob_size`.

Two noise filters run automatically:

- **Non-detection helpers** are removed from the compiled set: rules whose
  condition is a bare keyword (`powershell`, `php_uname`, `html_upload`) or a
  scoring fragment (`with_urls`, `without_attachments`, `without_images`,
  `network_smtp_raw`), plus regex helpers such as `Big_Numbers*`. Raw document
  heuristics that fire on ordinary files are removed as well: PDF structural
  rules (`multiple_filtering`, `suspicious_launch_action`), `rar_with_js`
  (``Rar!`` plus any ``.js`` substring), and bare x86 shellcode opcodes
  (`maldoc_indirect_function_call_3`, `maldoc_getEIP_method_1`) that match
  compressed stream bytes. They are building blocks or noise rules, so as
  standalone rules they only produce false positives. The removal is done in
  `vindex/rules/yara_prune.py`, and its fingerprint is part of the compiled
  bundle cache key so cache entries are rebuilt when the list changes.
- **Executable-only families** (`packers/`, `crypto/`, `antidebug_antivm/`) are
  evaluated only on ELF/PE files and known executable extensions. Packer and
  crypto-constant signatures produce structural matches on JPEG, ZIP and
  document bytes when applied to arbitrary data.

Additional runtime gates remove false positives without modifying the
downloaded rules: `capabilities/` and `malware/` YARA families are skipped on
plain-text log files (other rules, such as webshell detectors, still run); a
few families are restricted by extension (`PoetRat_Python` only on `.py`,
`header_evasion` only on `.pdf`); `function_through_object` is skipped on
client-side JS/TS files; and `invalid_xref_numbers` is suppressed.

These filters can be revisited by editing the prune list or the gate constants
in `vindex/rules/yara_prune.py` and `vindex/core/file_scanner.py`.

Example (`rules/external/yara/malicious macro.yar`):

```yara
rule suspicious_macro
{
    meta:
        description = "Detects suspicious VBA macro patterns"
    strings:
        $cmd = "Shell"
        $exec = "Execute"
    condition:
        $cmd or $exec
}
```

Rule names are prefixed with the source filename to avoid collisions. A YARA
hit on a file whose rule name or source path contains `webshell` is raised to
`CRITICAL` on disk regardless of the upstream tag.

## Sigma

Place Sigma YAML files in `rules.sigma_dirs`. `rules.sigma_mode` accepts three
values:

- `sql`: translate the detection to SQL and push filtering to the database.
- `memory`: evaluate rules in Python over row dictionaries.
- `auto`: try SQL translation, fall back to memory.

In `sql`/`auto` mode Vindex translates the detection to a parameterised
`WHERE` clause (identifiers quoted per vendor) and streams only candidate rows.
Matches are then re-verified in memory, so the filter can never create a false
positive.

Push-down is used only when:

1. Sigma is the only active engine (DSL, Python, YARA and IOC need every row), and
2. every Sigma rule is translatable (`|re` and unmapped fields fall back to a
   full scan for the whole table).

On wide tables this changes a scan from "transfer everything" to "transfer the
candidates": a 50k-row / 100 MB table scanned in ~2.0 s in memory mode took
~1.0 s with push-down and read a single row.

Supported detection features:

- field modifiers: `contains`, `startswith`, `endswith`, `re` (+`i`), `base64`,
  `base64offset`, `cidr`, `fieldref`, `windash`, `cased`, `exists`, `all`
- keyword selections (lists of strings matched against any field)
- `field: null` matches missing/NULL values; `|exists` tests presence
- string comparisons are case-insensitive (Sigma default), `|cased` opts out
- lists are OR-ed unless `|all` is used
- unmodified values support `*` and `?` wildcards
- conditions: `and`, `or`, `not`, parentheses, `1 of selection*`,
  `all of them`, `any of them`

Example (`rules/external/sigma/powershell_encoded_command.yml`):

```yaml
title: Encoded PowerShell Command
level: high
tags: [attack.t1059.001, powershell]
detection:
  selection:
    CommandLine|contains:
      - " -enc "
      - " -EncodedCommand "
  condition: selection
```

Sigma field names are auto-discovered against table columns. Overrides can be
configured under `sigma_mapping.overrides` in `config.yaml`.

## Log matching

The `logs` module applies the rules in `logs.sigma_dirs` line by line. The
default is the small curated bundled `web-logs` pack
(`vindex/data/rules/internal/web-logs`, or `~/.local/vindex/internal/web-logs`
in persistent mode); add `rules/external/sigma` for the full SigmaHQ set.

Rule selection avoids evaluating thousands of irrelevant predicates per line:

- Field-based rules are gated by the fields they read. If an Apache line has no
  `Image` or `CommandLine`, Windows process rules are skipped without being
  executed. The gate is derived from the predicate itself: it is enabled only
  when the predicate is false on a row with no fields.
- Every rule checks its Sigma `logsource` when the parsed format is a concrete
  one (Apache/Nginx, audit, syslog, firewall, database, ...). Field-based rules
  on generic JSON/KV/raw rows rely on the field gate because those formats do
  not identify a vendor; CSV/Zeek rows additionally validate `service` against
  `Channel` and require category fields (for example Sysmon `wmi_event` needs a
  consumer/filter field). This stops proxy, Zeek, Azure or Windows rules from
  firing on unrelated audit, web or firewall rows that happen to share field
  names such as `name`, `user_agent` or `status`.
- Keyword and negation-only rules run only for their Sigma `logsource`: web
  rules for Apache/Nginx/JSON/raw logs, Linux rules for syslog, and curated
  rules without a `logsource` everywhere. Proxy rules (`category: proxy`) run
  on Squid/HAProxy and generic JSON/KV/raw logs, not on Apache/Nginx access
  logs. Kernel dmesg timestamps (`[    0.145167]`) are not parsed as Xorg logs,
  so negation rules such as "public RDP listener" no longer fire on kernel
  boot messages.
- A missing field is never treated as an empty string. `field: null` and
  `field|exists: false` remain the ways to match absence; `field: ''` matches
  only a present, empty value.

`scan.use_processes: true` runs log files in worker processes because Sigma
evaluation is CPU-bound in Python. On the reference 964 MB / 5.14M-line log set
the full SigmaHQ set plus 6,896 IOCs completes in about 13 minutes with 8
workers; without field gating and log-source filtering the same scan takes
hours. The parser also accepts virtual-host-prefixed Apache access logs
(`example.com 1.2.3.4 - - [...]`), which are common on shared hosts.

## DSL

JSON/YAML predicate rules with `column`, `op`, and `value`.

Supported operators: `eq`, `ne`, `gt`, `lt`, `gte`, `lte`, `contains`,
`startswith`, `endswith`, `in`, `regex`, `like`.

Example (`rules/external/dsl/suspicious_email.json`):

```json
{
  "column": "email",
  "op": "regex",
  "value": "@evil\\.com$",
  "severity": "HIGH",
  "tags": ["phishing"]
}
```

## Python

Place `.py` files in `rules.python_dirs`. Each file must expose a callable
named `rule` that accepts a row dict and returns `bool`, `None` or a `RuleMatch`.

The rule runs in a restricted namespace (no `os`, `subprocess`, `eval`,
`importlib`).

Example (`rules/external/python/anomaly_detector.py`):

```python
from vindex.models import RuleMatch

def rule(row: dict):
    if row.get("failed_logins", 0) > 100:
        return RuleMatch(
            rule_id="python:bruteforce",
            rule_type="PYTHON",
            rule_name="bruteforce_detector",
            severity="CRITICAL",
            matched_data={"failed_logins": row.get("failed_logins")},
        )
    return False
```

## IOC

Indicators of compromise are loaded from CSV, MISP JSON, STIX2 bundles, and
directories under `iocs.*`. Supported types: MD5, SHA1, SHA256, IPv4, IPv6,
domain, URL, filename, email, user agent, CIDR, regex.

Exact-match types (hashes) use hash-set lookup. IP addresses are extracted from
the text with a single regex and checked against exact values and CIDR ranges.
Substring types (domains, URLs, filenames, email) share one Aho-Corasick pass per
cell, so the cost does not grow with the number of indicators.

Domain indicators require a token boundary: `evil.com` matches inside
`cdn.evil.com` and `evil.com/path`, but a short entry such as `u.gy` no longer
matches `xu.gya` or random identifiers.

### Reverse IOCs (allowlist)

`iocs.whitelist`, `iocs.whitelist_files` and `iocs.whitelist_dirs` define
reverse IOCs: indicators that must **never** be reported as IOC findings. They
use the same types and matching semantics as normal IOCs, so an allowlisted
domain also covers its subdomains, a CIDR allowlist covers every IP inside it
and a whitelisted regex suppresses matching indicator values. Files may be CSV
in the IOC schema, MISP/STIX, or plain text with one indicator per line
(optional `type:value` prefix, `#` comments); inline values follow the same
syntax (`10.0.0.5`, `domain:corp.example`, `hash_sha256:...`). The allowlist is
applied across all modules, EVTX included, and `~/.local/vindex/whitelist` is
loaded automatically in persistent mode.

In the `files` module the matching scope depends on the file type:

| File type | Hashes | Filename IOCs | Domain/URL/content IOCs |
| --- | --- | --- | --- |
| Text (PHP, JS, HTML, logs, JSON, …) | yes | yes | full text |
| PE / ELF / executable extensions | yes | yes | printable strings (`strings`-style, 4+ chars, 8 MB cap) |
| ZIP/JAR/OOXML (and other ZIP-format) archives | archive file only | archive file | members scanned in memory (bounded) |
| Images, other binaries | yes | yes | not scanned |

Hashes are always computed and matched on the outer file, so a known malware
sample is detected whatever its format. Content indicators are restricted to
text and to the printable strings extracted from executables: decoding
arbitrary binary data makes short domains match byte noise inside JPEGs, which
produced thousands of false positives in testing. ZIP-format archives
(`PK\x03\x04` magic, including JAR, DOCX/XLSX/PPTX and similar) are opened in
memory and their members evaluated with YARA and filename/content IOCs; nested
archives are followed up to depth 2, at most 1024 members, 8 MB per member and
32 MB total, encrypted or oversized members are skipped, and member findings
carry `meta.archive_member` / `matched_data.archive_member`.

To cut incidental matches, textual IOC hits (domain/URL/CIDR/IP) are ignored in
documentation files (README/LICENSE/docs, Markdown/RST/AsciiDoc), in SVG files
and in comment-only source-code locations; vendored dependency directories
(`vendor/`, `node_modules/`, etc.) skip filename/content IOC matching entirely
(hash matches are still kept); CIDR hits in `.json`/`.php` config files and
domain hits in `.ini`/blocklist files are skipped.

Example CSV (`rules/external/iocs/hashes.csv`):

```csv
type,value,source,tags,severity,meta_json
hash_sha256,d2b...abc,threat_feed_1,mware,HIGH,"{}"
domain,evil-c2.com,threat_feed_1,c2,CRITICAL,"{}"
```

## SQL correlation scenarios

The per-row engines see one row of one table at a time, so they cannot answer
questions that need a JOIN. A scenario is a read-only query, with one variant
per dialect and a mapping from aliases to table-name suffixes:

```yaml
scenarios:
  enabled: true
  # dirs defaults to the bundled scenarios
  # (vindex/data/rules/internal/scenarios; persistent: ~/.local/vindex/internal/scenarios)
  limit: 500
  inline:
    - name: Administrator created recently
      severity: HIGH
      tags: [custom, persistence]
      tables:
        users: users
        usermeta: usermeta
      mysql: |
        SELECT u.ID, u.user_login
        FROM {users} AS u
        JOIN {usermeta} AS m ON m.user_id = u.ID
        WHERE m.meta_key = 'wp_capabilities'
          AND m.meta_value LIKE '%administrator%'
          AND u.user_registered >= DATE_SUB(NOW(), INTERVAL 30 DAY)
```

`tables` maps each `{alias}` placeholder to a table-name suffix. On discovery,
`users` matches any table ending in `users` (for example `app_users`); the
shortest match wins and equally specific candidates are reported as ambiguous
instead of guessed. The
query may be `query` (all dialects) or `mysql`/`postgresql`/`sqlite`.
Only one `SELECT`/`WITH` statement is accepted; comments, semicolons and
write/DDL/file keywords (`INTO`, `LOAD_FILE`, `COPY`, `SET`, …) are rejected,
and the connector runs the statement without autocommit writes. A scenario
whose tables are missing is skipped silently.

Bundled scenarios in `vindex/data/rules/internal/scenarios/` (enabled by
default; no time window is applied, compare reported dates with the incident
timeline):

| Scenario | Tables |
|---|---|
| WordPress administrator accounts | `*_users` + `*_usermeta` |
| WordPress accounts sharing an identical password hash | `*_users` + `*_usermeta` |
| WordPress user timestamp tampering or cloned password hash | `*_users` + `*_usermeta` |
| Joomla Super User accounts | `*_users` + `*_user_usergroup_map` |
| Magento 2 administrator accounts | `admin_user` + `authorization_role` |
| PrestaShop SuperAdmin employee | `employee` |
| Moodle site administrator accounts | `user` + `config` |
| Drupal 7 administrator accounts | `users` + `users_roles` |
| Drupal 8+ administrator accounts | `users_field_data` + `users_roles` |
| Joomla Super User with personal or disposable mailbox | `*_users` + `*_user_usergroup_map` |
| Joomla administrator accounts created in a burst | `*_users` + `*_user_usergroup_map` |
| Joomla Super User that never logged in | `*_users` + `*_user_usergroup_map` |
| Suspicious MySQL triggers touching auth or config tables | `TRIGGERS` |

Use `vindex scenarios --check` to validate custom queries before a scan.

## Schema objects and file correlation

Row rules cannot see schema objects or the filesystem, so two extra passes run
in the `sql` module:

* **Schema objects** — `triggers`, `events`, `routines`, `views`, UDFs and
  plugins are read from the catalog (`information_schema` on MySQL/MariaDB,
  `pg_*` on PostgreSQL, `sqlite_master` on SQLite). A trigger that calls
  `sys_exec`, writes files, rewrites privileges or hides a `UNION SELECT` is
  reported as `DB_OBJECT`, even though no row contains it.
* **File correlation** — when `sql` and `files` run together, script paths
  referenced by database rows are joined with the file scan: the referenced
  script was scanned and matched YARA (CRITICAL), was scanned (HIGH), exists
  under a scanned path (MEDIUM) or is missing (LOW, orphan reference).

## Bundled post-exploitation packs

`vindex/data/rules/internal/` (copied to `~/.local/vindex/internal/` by
`vindex update`) contains curated rules for database contents: the generic `db`
pack (code patterns, account anomalies, upload profiles, SEO spam), Joomla/JCE
(CVE-2026-48907), WordPress options and content, Drupal body fields, plus
generic web shell, obfuscated JavaScript, SQL injection, reverse shell and
credential detection. The bundled packs are part of the default `rules.sigma_dirs`,
`rules.python_dirs`, `logs.sigma_dirs` and `scenarios.dirs`; if you override
those lists, add the bundled directories back explicitly. See
`vindex/data/rules/internal/README.md` for the catalog and interpretation
guidance.

## THOR / Nextron signatures

THOR Lite ships a signature package (`sigrev`, `changes.log`, `sigma/*.yms`,
`yara/*.yas`, `iocs/*.dat`, `misc/*.dat`). It is not a public rule repository:
the files are encrypted/packed in Nextron's signature format (a common header,
no readable YAML/YARA) and are updated by the THOR updater under its license.
The `sigma/` tree mirrors SigmaHQ (`windows`, `linux`, `macos`, `web`,
`emerging-threats`), so those rules are SigmaHQ-derived and are available
directly from the upstream project; the rest are Nextron's own APT signatures
and IOCs. Do not redistribute or attempt to convert them.

To get equivalent coverage, point `update.sources` at the public upstreams:

| Kind | Source | Notes |
|---|---|---|
| Sigma | `SigmaHQ/sigma` (base) | downloaded by `vindex update`, includes `rules-emerging-threats` |
| YARA | `Yara-Rules/rules` | GPL-2.0 |
| YARA | `Neo23x0/signature-base` | Detection Rule License 1.1 |
| YARA | `reversinglabs/reversinglabs-yara-rules` | MIT; malware families installed by default (certificate blocklist excluded) |
| YARA | `YARAHQ/yara-forge` | GPL-3.0 tooling; bundled rules keep upstream licenses; `core` installed by default |
| YARA | `CitizenLab/malware-signatures` | CC BY 4.0; installed by default |
| YARA | `elastic/protections-artifacts` | check the upstream license |
| IOC | `Neo23x0/signature-base/iocs` | `mixed` / `regex_list` parsers |
| IOC | abuse.ch URLhaus/ThreatFox | free Auth-Key since Oct 2026 |
| IOC | C2IntelFeeds, TweetFeed, OpenPhish, Spamhaus, ET | built-in feed presets |
| IOC | `CitizenLab/malware-indicators` | **CC BY-NC-SA 4.0**: non-commercial, share-alike; opt-in only |

Citizen Lab YARA attribution: the rules downloaded from
`citizenlab/malware-signatures` are © The Citizen Lab, University of Toronto,
licensed under CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/). Vindex
does not bundle them in the package; they are part of the default standard
sources installed by `vindex update` (disable them with
`standard_sources: false`), and the upstream README is kept alongside the rules.
The indicator repository
(`citizenlab/malware-indicators`) is CC BY-NC-SA 4.0, so it is **not** part of
the default sources: enable it only for non-commercial use and keep the
share-alike terms.

```yaml
update:
  sources:
    - name: yara-rules
      kind: yara
      url: https://github.com/Yara-Rules/rules/archive/refs/heads/master.zip
      include: ["**/*.yar"]
    - name: signature-base
      kind: yara
      url: https://github.com/Neo23x0/signature-base/archive/refs/heads/master.zip
      include: ["yara/*.yar", "yara/**/*.yar"]
    - name: signature-base-c2
      kind: ioc
      url: https://raw.githubusercontent.com/Neo23x0/signature-base/master/iocs/c2-iocs.txt
      parser: mixed
```
