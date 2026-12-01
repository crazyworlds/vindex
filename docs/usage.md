# Usage — Vindex

Vindex is a CLI tool that scans database contents against Sigma rules, YARA
rules, custom DSL rules, Python callables, and IOCs.

## Install

Always install inside a virtual environment; installing into the system Python
is discouraged and blocked by default on modern distributions (PEP 668).

```bash
git clone https://github.com/crazyworlds/vindex.git
cd vindex

python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
python -m pip install --upgrade pip

pip install .                  # minimal: SQLite + DSL/Python rules
# pip install ".[all]"         # YARA, Sigma, MySQL, PostgreSQL, STIX2
# pip install -e ".[dev]"      # development (editable + pytest + ruff)
```

The `vindex` console script is installed into the environment. Alternatively
run `python run.py`. Remember to `deactivate` when finished, and delete
`.venv/` to start over.

## Configuration

```bash
vindex init-config --out config.yaml
```

Edit `config.yaml` and set at least `database.uri`. Supported URI schemes:

- `sqlite:///path/to/db.sqlite`
- `mysql://user:pass@host/db`
- `postgresql://user:pass@host/db`

`${ENV:VAR}` placeholders in the YAML file are resolved from the environment.

## Update rules from upstream

```bash
vindex update-rules --kind all
vindex update-rules --kind yara  --yara-dest rules/yara
vindex update-rules --kind sigma --sigma-dest rules/sigma
```

Downloads the official YARA-Rules and SigmaHQ archives and flattens them into
the destination directories.

## Update IOC feeds

```bash
vindex update-iocs --list
vindex update-iocs --feed all --dest iocs/feeds
vindex update-iocs --feed tweetfeed,c2intel-domains,et-compromised --dest iocs/feeds
```

Feeds are normalised to the CSV format read by the IOC loader. `urlhaus` and
`threatfox` require a free abuse.ch Auth-Key:

```bash
export ABUSECH_AUTH_KEY="your-key"
vindex update-iocs --feed urlhaus,threatfox --dest iocs/feeds
```

`--feed all` skips the keyed feeds with a warning when the key is absent. Point
`iocs.dirs` at the destination directory to use the feeds during a scan.

## Post-exploitation packs

`packs/` ships curated rules for database contents: Joomla/JCE (CVE-2026-48907),
WordPress options and content, Drupal body fields, plus generic web shell,
obfuscated JavaScript, SQL injection, reverse shell and credential detection.
Add them next to the downloaded rule sets:

```yaml
rules:
  sigma_dirs: ["rules/sigma", "packs/generic", "packs/joomla", "packs/wordpress"]
  sigma_mode: memory
  python_dirs: ["packs/generic", "packs/joomla", "packs/wordpress"]
```

Use `sigma_mode: memory` when a pack rule cannot be translated to SQL; the
push-down optimiser only engages when every active Sigma rule is translatable.
See `packs/README.md` for the rule catalog and false-positive guidance.

## Scan a database

```bash
vindex scan --config config.yaml --db-uri "sqlite:///target.db"
```

| Option | Description |
|--------|-------------|
| `-c, --config` | YAML config file |
| `--db-uri` | Override the database URI |
| `--tables` | Comma-separated table list (supports `schema.*`) |
| `--exclude-tables` | Comma-separated table exclusions |
| `--batch-size` | Rows per batch (default: from config, 10000) |
| `--workers` | Parallel table workers (default: from config, 4) |
| `--resume / --no-resume` | Resume from a checkpoint (defaults to config) |
| `--output TYPE[:PATH]` | Output handler: jsonl, sarif, console, table |
| `--no-cache` | Ignore the compiled-rule cache |
| `--dry-run` | Show the scan plan without scanning |

## List tables

```bash
vindex list-tables --db-uri "sqlite:///target.db"
```

## Validate rules

```bash
vindex test-rules --rules-dir rules
```

## Manage checkpoints

```bash
vindex list-scans
vindex list-scans --scan-id case-001 --clear
```

Checkpoints live in `~/.cache/vindex/checkpoints.db`. To resume, keep the same
`scan.scan_id` and set `scan.resume: true` (or pass `--resume`).

## Version

```bash
vindex version
```
