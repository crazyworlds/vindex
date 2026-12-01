# Vindex

Database scanner with Sigma, YARA, and IOC support.

Portable CLI tool (Python) to scan database contents against Sigma rules,
YARA rules, custom DSL rules, Python callables, and IOCs. Supports MySQL,
PostgreSQL, SQLite with an extensible database abstraction layer.

**Name origin:** *Vindex* (Latin) — in archaic Roman law, the *vindex*
physically intervenes to stop forced execution and personally assumes the
burden of procedural verification. Transposed to DFIR: when a database is
under suspicion of compromise, Vindex inspects the evidence with objective
rules to separate the legitimate from the illicit.

## Install

```bash
pip install -e .
```

## Quick start

```bash
vindex init-config --out config.yaml
# edit config.yaml (set database.uri)
vindex scan --config config.yaml --db-uri "sqlite:///target.db"
```

## CLI

```
vindex scan [OPTIONS]
vindex init-config
vindex test-rules
vindex list-tables
```

See `.kilo/plans/db-scanner-sigma-yara.md` for the full design.
