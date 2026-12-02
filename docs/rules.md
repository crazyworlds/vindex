# Rules — Vindex

Vindex supports five rule types: YARA, Sigma, DSL, Python, and IOC.

## Rule metadata and severity

Every rule reports a `severity`, one of `INFO`, `LOW`, `MEDIUM`, `HIGH`,
`CRITICAL` (default `MEDIUM` when unset). Sigma uses the rule's `level`; YARA
uses a severity tag if present, otherwise `MEDIUM`; DSL and Python set it
explicitly. Each match carries:

| Field | Meaning |
|-------|---------|
| `rule_id` | Engine-prefixed identifier (`sigma:…`, `yara:…`, `python:…`, `ioc:…`) |
| `rule_type` | `YARA`, `SIGMA_SQL`, `SIGMA_MEMORY`, `DSL`, `PYTHON`, `IOC` |
| `rule_name` | Human-readable title |
| `severity` | `INFO` \| `LOW` \| `MEDIUM` \| `HIGH` \| `CRITICAL` |
| `tags` | Tags (e.g. ATT&CK technique IDs) |
| `matched_data` | The offending column values / file excerpt (secrets redacted) |
| `row_pk` | Primary key of the row, line number (logs) or SHA-256 (files) |
| `table` | Table name, or file path for the files/logs modules |
| `timestamp` | ISO-8601 match time (UTC) |

## YARA

Place `.yar` or `.yara` files in the configured `rules.yara_dirs`. Rules are
compiled with `yara-python` and scanned against BINARY, TEXT, and JSON columns.

Large BLOBs are streamed in chunks and skipped when they exceed
`scan.yara_max_blob_size`.

Example (`rules/yara/malicious macro.yar`):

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

Rule names are prefixed with the source filename to avoid collisions.

## Sigma

Place Sigma YAML files in `rules.sigma_dirs`. Two modes are available:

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

- field modifiers: `contains`, `startswith`, `endswith`, `re`, `base64`, `all`
- lists are OR-ed unless `|all` is used
- unmodified values support `*` and `?` wildcards
- conditions: `and`, `or`, `not`, parentheses, `1 of selection*`,
  `all of them`, `any of them`

Example (`rules/sigma/powershell_encoded_command.yml`):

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

## DSL

JSON/YAML predicate rules with `column`, `op`, and `value`.

Supported operators: `eq`, `ne`, `gt`, `lt`, `gte`, `lte`, `contains`,
`startswith`, `endswith`, `in`, `regex`, `like`.

Example (`rules/dsl/suspicious_email.json`):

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
named `rule` that accepts a row dict and returns `bool` or a `RuleMatch`.

The rule runs in a restricted namespace (no `os`, `subprocess`, `eval`,
`importlib`).

Example (`rules/python/anomaly_detector.py`):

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

Example CSV (`iocs/hashes.csv`):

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
  dirs: ["packs/scenarios"]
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

`tables` maps each `{alias}` placeholder to a suffix. On discovery, `users`
matches `wp_users`, `jos_users` or `salsta_users`; the shortest match wins and
equally specific candidates are reported as ambiguous instead of guessed. The
query may be `query` (all dialects) or `mysql`/`postgresql`/`sqlite`.
Only one `SELECT`/`WITH` statement is accepted; comments, semicolons and
write/DDL/file keywords (`INTO`, `LOAD_FILE`, `COPY`, `SET`, …) are rejected,
and the connector runs the statement without autocommit writes. A scenario
whose tables are missing is skipped silently.

Bundled scenarios in `packs/scenarios/`:

| Scenario | Tables |
|---|---|
| WordPress administrator registered recently | `*_users` + `*_usermeta` |
| Joomla Super User registered recently | `*_users` + `*_user_usergroup_map` |
| Magento 2 administrator created recently | `admin_user` + `authorization_role` |
| PrestaShop SuperAdmin employee | `employee` |
| Moodle site administrator created recently | `user` + `config` |
| Drupal 7 administrator created recently | `users` + `users_roles` |
| Drupal 8+ administrator created recently | `users_field_data` + `users_roles` |

Use `vindex scenarios --check` to validate custom queries before a scan.

## Bundled post-exploitation packs

`packs/` contains curated rules for database contents: Joomla/JCE
(CVE-2026-48907), WordPress options and content, Drupal body fields, and generic
web shell, obfuscated JavaScript, SQL injection, reverse shell and credential
detection. Add the pack directories to `rules.sigma_dirs` and
`rules.python_dirs`; see `packs/README.md` for the catalog and interpretation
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
| Sigma | `SigmaHQ/sigma` (base) | downloaded by `vindex update-rules`/`update`, includes `rules-emerging-threats` |
| YARA | `Yara-Rules/rules` | GPL-2.0 |
| YARA | `Neo23x0/signature-base` | Detection Rule License 1.1 |
| YARA | `CitizenLab/malware-signatures` | CC BY 4.0; installed by default |
| YARA | `elastic/protections-artifacts` | check the upstream license |
| IOC | `Neo23x0/signature-base/iocs` | `mixed` / `regex_list` parsers |
| IOC | abuse.ch URLhaus/ThreatFox | free Auth-Key since Oct 2026 |
| IOC | C2IntelFeeds, TweetFeed, OpenPhish, Spamhaus, ET | built-in feed presets |
| IOC | `CitizenLab/malware-indicators` | **CC BY-NC-SA 4.0**: non-commercial, share-alike; opt-in only |

Citizen Lab YARA attribution: the rules downloaded from
`citizenlab/malware-signatures` are © The Citizen Lab, University of Toronto,
licensed under CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/). Vindex
does not bundle them; `vindex update` downloads them at the user's request and
keeps the upstream README alongside the rules. The indicator repository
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
