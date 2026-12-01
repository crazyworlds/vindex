# Rules — Vindex

Vindex supports five rule types: YARA, Sigma, DSL, Python, and IOC.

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
domain, URL, filename, email, CIDR, regex.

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
| YARA | `elastic/protections-artifacts` | check the upstream license |
| IOC | `Neo23x0/signature-base/iocs` | `mixed` / `regex_list` parsers |
| IOC | abuse.ch URLhaus/ThreatFox | free Auth-Key since Oct 2026 |
| IOC | C2IntelFeeds, TweetFeed, OpenPhish, Spamhaus, ET | built-in feed presets |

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
      include: ["yara/**/*.yar"]
    - name: signature-base-c2
      kind: ioc
      url: https://raw.githubusercontent.com/Neo23x0/signature-base/master/iocs/c2-iocs.txt
      parser: mixed
```
