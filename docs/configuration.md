# Configuration — Vindex

Configuration is loaded from a YAML file, with environment variable
interpolation (`${ENV:VAR}`) and CLI overrides.

## Full reference

```yaml
database:
  uri: "sqlite:///target.db"
  # type: mysql | postgresql | sqlite
  # host: localhost
  # port: 3306
  # username: user
  # password: ${ENV:DB_PASSWORD}
  # database: mydb
  # ssl_ca: /path/ca.pem
  # extra_params: {}

scan:
  tables: ["*"]
  exclude_tables: ["tmp_*"]
  batch_size: 10000
  max_workers: 4
  use_processes: false
  resume: false
  scan_id: null
  yara_max_blob_size: 67108864
  yara_chunk_size: 1048576

rules:
  yara_dirs: ["rules/yara"]
  sigma_dirs: ["rules/sigma"]
  sigma_mode: "sql"
  dsl_dirs: ["rules/dsl"]
  python_dirs: ["rules/python"]
  cache_dir: "~/.cache/vindex/rules"

iocs:
  dirs: ["iocs"]
  misp_files: ["iocs/misp_export.json"]
  stix_files: ["iocs/stix_bundle.json"]
  csv_files: ["iocs/hashes.csv", "iocs/ips.csv"]

output:
  handlers:
    - type: jsonl
      path: "results/scan_${TIMESTAMP}.jsonl"
    - type: sarif
      path: "results/scan_${TIMESTAMP}.sarif"
    - type: console
      level: "info"
    # - type: table
    #   database_uri: "sqlite:///results.db"
    #   table: "scan_results"

sigma_mapping:
  auto_discover: true
  overrides: {}

logging:
  level: "INFO"
  format: "json"
```

## Sections

| Section | Purpose |
|---------|---------|
| `database` | Connection URI or structured DB config (SQLite, MySQL, PostgreSQL) |
| `scan` | Table selection, batching, parallelism, YARA limits |
| `rules` | Rule directories per engine, `sigma_mode` (`memory`\|`sql`\|`auto`), cache dir |
| `iocs` | IOC sources: directories, MISP, STIX2, CSV |
| `output` | Enabled output handlers (jsonl, sarif, console, table) |
| `sigma_mapping` | Sigma field → column overrides and auto-discovery |
| `logging` | Log level and format |

CLI flags override config values where applicable.
