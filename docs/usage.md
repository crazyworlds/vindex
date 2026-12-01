# Usage — Vindex

Vindex is a CLI tool to scan database contents against Sigma rules, YARA
rules, custom DSL rules, Python callables, and IOCs.

## Install

```bash
pip install -e .
```

This installs the `vindex` console script.

## Configuration

Generate a starter configuration:

```bash
vindex init-config --out config.yaml
```

Edit `config.yaml` and set at least `database.uri`. Supported URI schemes:

- `sqlite:///path/to/db.sqlite`
- `mysql://user:pass@host/db` (asyncmy / PyMySQL)
- `postgresql://user:pass@host/db` (asyncpg)

Environment interpolation is supported in structured config values using
`${ENV:VAR_NAME}`.

## Scan a database

```bash
vindex scan --config config.yaml --db-uri "sqlite:///target.db"
```

Common options:

| Option | Description |
|--------|-------------|
| `-c, --config` | YAML config file |
| `--db-uri` | Override the database URI |
| `--tables` | Comma-separated table list (supports `schema.*`) |
| `--exclude-tables` | Comma-separated table exclusions |
| `--batch-size` | Rows per batch (default: 10000) |
| `--workers` | Parallel workers (default: 4) |
| `--processes` | Use processes instead of threads |
| `--resume [SCAN_ID]` | Resume from a checkpoint |
| `--output HANDLER[:PATH]` | Output handler: jsonl, sarif, console, table |
| `--sigma-mode` | sql \| memory \| auto (default: sql) |
| `--dry-run` | Show the scan plan without scanning |

## List tables

```bash
vindex list-tables --db-uri "sqlite:///target.db"
```

## Validate rules

```bash
vindex test-rules --rules-dir rules
```

## Version

```bash
vindex version
```
