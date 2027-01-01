"""Typer CLI entrypoint for Vindex."""

from __future__ import annotations

import asyncio
import difflib
import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console

from vindex import display_version
from vindex.branding import print_banner
from vindex.checkpoint.store import CheckpointStore, DEFAULT_DB_PATH
from vindex.config import _INTERNAL_RULES_ROOT, OutputHandlerConfig, load_config
from vindex.core.cleaner import Cleaner
from vindex.core.scanner import Scanner
from vindex.db.factory import create_database
from vindex.exceptions import VindexError
from vindex.ioc.export import extract_iocs_from_findings, write_export
from vindex.ioc.feeds import FEEDS
from vindex.models import RuleMatch, ScanResult
from vindex.output.sqlite_db import SQLiteOutputDB
from vindex.pseudo.store import MappingStore
from vindex.persistent import (
    component_status,
    extra_dir,
    hayabusa_dir,
    install_persistent,
    internal_dir,
    ioc_dir,
    persistent_root,
    remap_internal_paths,
    sigma_dir,
    whitelist_dir,
    yara_dir,
)
from vindex.rules import create_yara_engine
from vindex.rules.dsl_engine import DslEngine
from vindex.rules.python_engine import PythonEngine
from vindex.rules.sigma_engine import SigmaEngine
from vindex.scenarios import ScenarioLoader, validate_query
from vindex.updater import UpdateRunner

# Cap the rendered width so help text and panels wrap at a readable column
# instead of stretching across ultra-wide TTYs.
_tty_columns = shutil.get_terminal_size(fallback=(80, 24)).columns
console = Console(width=min(_tty_columns, 110))
err_console = Console(stderr=True, width=min(_tty_columns, 110))

class AlphabeticalTyperGroup(typer.main.TyperGroup):
    """TyperGroup that lists subcommands alphabetically in help output."""

    def list_commands(self, ctx: typer.Context) -> list[str]:
        return sorted(super().list_commands(ctx))


class AlphabeticalTyper(typer.Typer):
    """Typer application that lists subcommands alphabetically in help output."""

    def __init__(self, **kwargs: Any) -> None:
        kwargs.setdefault("cls", AlphabeticalTyperGroup)
        super().__init__(**kwargs)


app = AlphabeticalTyper(
    name="vindex",
    help="Vindex — DFIR scanner with Sigma, YARA, and IOC support.",
    no_args_is_help=True,
    rich_help_panel="Vindex",
)


def version_callback(value: bool) -> None:
    if value:
        console.print(f"[bold #F59E0B]Vindex[/] [dim]v{display_version()}[/]")
        raise typer.Exit()


@app.callback()
def _main(
    ctx: typer.Context,
    no_banner: Annotated[
        bool, typer.Option("--no-banner", help="Suppress the startup banner")
    ] = False,
    full_banner: Annotated[
        bool,
        typer.Option(
            "--full-banner",
            help="Show the full block-letter wordmark instead of the compact header",
        ),
    ] = False,
    version: Annotated[
        bool | None,
        typer.Option(
            "--version",
            "-V",
            callback=version_callback,
            is_eager=True,
            help="Show version and exit",
        ),
    ] = None,
) -> None:
    """Vindex — Database, Files and Logs DFIR Scanner."""

    # `vindex version` prints its own version line: skip the banner to avoid a duplicate.
    if not no_banner and ctx.invoked_subcommand != "version":
        print_banner(err_console, display_version(), compact=not err_console.is_terminal, full=full_banner)


def _run_async(coro) -> None:
    """Run an async coroutine from a synchronous Typer command."""

    try:
        asyncio.run(coro)
    except KeyboardInterrupt:
        console.print("[yellow]Interrupted by user[/yellow]")
        raise typer.Exit(code=130) from None
    except (VindexError, FileNotFoundError) as exc:
        console.print(f"[red]Error: {exc}[/red]")
        raise typer.Exit(code=1) from None


def _show_command_help(ctx: typer.Context) -> None:
    """Print the help text for the command bound to ``ctx``."""

    console.print(ctx.command.get_help(ctx))


def _consume_help_value(
    ctx: typer.Context, param: typer.CallbackParam, value
) -> str | list[str] | None:
    """If ``--help``/``-h`` was passed as the *value* of a value-taking option
    (e.g. ``scan --db-uri --help``), show this command's help instead of
    treating ``--help`` as an argument and running the command with an empty URI.
    """
    if isinstance(value, str) and value in ("--help", "-h"):
        _show_command_help(ctx)
        raise typer.Exit()
    if isinstance(value, (list, tuple)) and ("--help" in value or "-h" in value):
        _show_command_help(ctx)
        raise typer.Exit()
    return value  # type: ignore[no-any-return]


def _interactive_terminal() -> bool:
    """True when stdin is a TTY (safe to prompt the user)."""

    import sys

    return sys.stdin.isatty()


_PSEUDO_TOKEN_RE = re.compile(r"[A-Za-z0-9_@.\-:/]+")
_FUZZY_CUTOFF = 0.9
_FUZZY_MIN_LEN = 6


def _decode_exact(text: str, pairs: list[tuple[str, str]]) -> str:
    """Replace exact pseudonym tokens with originals, longest token first."""

    for pseudo, original in sorted(pairs, key=lambda pair: -len(pair[0])):
        if pseudo and pseudo in text:
            text = text.replace(pseudo, original)
    return text


def _decode_fuzzy(text: str, pairs: list[tuple[str, str]]) -> str:
    """Best-effort restore of LLM-mutated tokens (casing/punctuation drift)."""

    pseudo_map = {pseudo: original for pseudo, original in pairs if pseudo}
    if not pseudo_map:
        return text
    # Case-insensitive candidate map: an LLM frequently upper/lowercases tokens.
    lowered_map = {pseudo.lower(): pseudo for pseudo in pseudo_map}

    def _restore(match: re.Match[str]) -> str:
        token = match.group(0)
        if token in pseudo_map:
            return pseudo_map[token]
        lowered = token.lower()
        if lowered in lowered_map:
            return pseudo_map[lowered_map[lowered]]
        if len(token) < _FUZZY_MIN_LEN:
            return token
        close = difflib.get_close_matches(lowered, list(lowered_map), n=1, cutoff=_FUZZY_CUTOFF)
        return pseudo_map[lowered_map[close[0]]] if close else token

    return _PSEUDO_TOKEN_RE.sub(_restore, text)


ai_app = typer.Typer(
    help="AI-assisted triage: export packets, pseudonymize findings, decode responses."
)
app.add_typer(ai_app, name="ai")


@ai_app.command("decode")
def ai_decode(
    scan_id: Annotated[str, typer.Argument(
        help="Scan id whose mappings to use from the unified output DB",
        callback=_consume_help_value,
    )],
    mapping: Annotated[str | None, typer.Option(
        "--mapping",
        help="Legacy SQLite mapping DB (default: unified output DB)",
        callback=_consume_help_value,
    )] = None,
    input: Annotated[str, typer.Option(
        "--input",
        help="LLM response file (JSON/JSONL/text)",
        callback=_consume_help_value,
    )] = ...,  # type: ignore[assignment]
    output: Annotated[
        str | None, typer.Option(
            "--output",
            help="Decoded output path (default: stdout)",
            callback=_consume_help_value,
        )
    ] = None,
    fuzzy: Annotated[
        bool, typer.Option("--fuzzy/--no-fuzzy", help="Tolerate LLM-mutated tokens")
    ] = True,
    output_format: Annotated[
        str, typer.Option(
            "--format",
            help="Output format: text, json",
            callback=_consume_help_value,
        )
    ] = "text",
    db_path: Annotated[
        str, typer.Option(
            "--db-path",
            help="Unified output database path",
            callback=_consume_help_value,
        )
    ] = DEFAULT_DB_PATH,
) -> None:
    """Restore original values in an AI response using a scan's mappings."""

    from vindex.pseudo import MappingStore

    if mapping:
        mapping_path = Path(mapping).expanduser()
        if not mapping_path.exists():
            console.print(f"[red]Mapping DB not found: {mapping_path}[/red]")
            raise typer.Exit(code=1)
        store = MappingStore.from_path(mapping_path)
    elif scan_id:
        store = MappingStore.from_output(db_path, scan_id)
    else:
        console.print("[red]Specify a scan id or --mapping[/red]")
        raise typer.Exit(code=1)
    try:
        pairs = store.pairs()
        text = Path(input).expanduser().read_text(encoding="utf-8")
        decoded = _decode_exact(text, pairs)
        if fuzzy:
            decoded = _decode_fuzzy(decoded, pairs)
    finally:
        store.close()

    if output_format == "json":
        import json
        result = {"decoded": decoded, "mappings_used": len(pairs)}
        if output:
            Path(output).expanduser().write_text(json.dumps(result, indent=2), encoding="utf-8")
        else:
            console.print(json.dumps(result, indent=2))
    else:
        if output:
            Path(output).expanduser().write_text(decoded, encoding="utf-8")
            console.print(f"[green]Decoded[/green] {len(pairs)} mapping(s) -> {output}")
        else:
            console.print(decoded)


@ai_app.command("encode")
def ai_encode(
    scan_id: Annotated[str, typer.Argument(
        help="Scan id whose findings to pseudonymize",
        callback=_consume_help_value,
    )],
    mapping: Annotated[str | None, typer.Option(
        "--mapping",
        help="Legacy SQLite mapping DB (default: unified output DB)",
        callback=_consume_help_value,
    )] = None,
    output: Annotated[
        str | None, typer.Option(
            "--output",
            "-o",
            help="Output path (default: stdout)",
            callback=_consume_help_value,
        )
    ] = None,
    db_path: Annotated[
        str, typer.Option(
            "--db-path",
            help="Unified output database path",
            callback=_consume_help_value,
        )
    ] = DEFAULT_DB_PATH,
) -> None:
    """Pseudonymize an already-executed scan's findings using its mappings."""

    from vindex.output.report import normalize_finding
    from vindex.pseudo.bundle import anonymize_findings
    from vindex.pseudo.store import MappingStore

    _scan, findings, _stats = _load_scan_findings(scan_id, db_path)
    findings = [normalize_finding(f) for f in findings]

    if mapping:
        mapping_path = Path(mapping).expanduser()
        if not mapping_path.exists():
            console.print(f"[red]Mapping DB not found: {mapping_path}[/red]")
            raise typer.Exit(code=1)
        store = MappingStore.from_path(mapping_path)
    else:
        store = MappingStore.from_output(db_path, scan_id)
    try:
        anon = anonymize_findings(findings, store)
    finally:
        store.close()

    text = "".join(json.dumps(f, ensure_ascii=False, default=str) + "\n" for f in anon)
    if output:
        out_path = Path(output).expanduser()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text, encoding="utf-8")
        console.print(f"[green]Anonymized[/green] {len(anon)} finding(s) -> {out_path}")
    else:
        console.print(text, end="")


@ai_app.command("export")
def ai_export(
    scan_id: Annotated[str, typer.Argument(
        help="Scan id whose findings to package",
        callback=_consume_help_value,
    )],
    output: Annotated[
        str | None, typer.Option(
            "--output",
            "-o",
            help="Output path (default: stdout)",
            callback=_consume_help_value,
        )
    ] = None,
    output_format: Annotated[
        str, typer.Option(
            "--format",
            help="Output format: json, markdown",
            callback=_consume_help_value,
        )
    ] = "json",
    db_path: Annotated[
        str, typer.Option(
            "--db-path",
            help="Unified output database path",
            callback=_consume_help_value,
        )
    ] = DEFAULT_DB_PATH,
    mapping: Annotated[
        str | None, typer.Option(
            "--mapping",
            help="Legacy SQLite mapping DB (default: unified output DB)",
            callback=_consume_help_value,
        )
    ] = None,
    title: Annotated[str | None, typer.Option(
        "--title",
        help="Packet title",
        callback=_consume_help_value,
    )] = None,
    max_tokens: Annotated[
        int, typer.Option("--max-tokens", help="Token budget for the packet")
    ] = 8000,
) -> None:
    """Build a compact anonymized LLM triage packet from a scan's findings."""

    from vindex.output.report import normalize_finding
    from vindex.pseudo.bundle import build_ai_bundle
    from vindex.pseudo.store import MappingStore

    _scan, findings, _stats = _load_scan_findings(scan_id, db_path)
    findings = [normalize_finding(f) for f in findings]

    store = None
    if mapping:
        mapping_path = Path(mapping).expanduser()
        if not mapping_path.exists():
            console.print(f"[red]Mapping DB not found: {mapping_path}[/red]")
            raise typer.Exit(code=1)
        store = MappingStore.from_path(mapping_path)
    else:
        candidate = MappingStore.from_output(db_path, scan_id)
        if candidate.pairs():
            store = candidate
        else:
            candidate.close()

    try:
        rendered, packet = build_ai_bundle(
            findings,
            output_format=output_format,
            max_tokens=max_tokens,
            scan_id=scan_id,
            title=title,
            mapping=store,
        )
    finally:
        if store is not None:
            store.close()

    if output:
        out_path = Path(output).expanduser()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
        console.print(
            f"[green]Bundle written[/green] {len(packet.get('findings') or [])} "
            f"finding(s) -> {out_path}"
        )
    else:
        console.print(rendered)


@app.command()
def init_config(
    out: Annotated[str, typer.Option(
        "--out",
        "-o",
        help="Output config path",
        callback=_consume_help_value,
    )] = "config.yaml",
    preset: Annotated[
        str | None, typer.Option(
            "--preset",
            help="Preset: minimal, full (default: full)",
            callback=_consume_help_value,
        )
    ] = "full",
) -> None:
    """Generate a starter configuration file.

    Presets:
      full      All sections with commented examples (from config.example.yaml)
      minimal   Essential sections only, uncommented for quick start
    """

    if preset == "minimal":
        config_text = MINIMAL_CONFIG
    elif preset == "full":
        source = Path("config.example.yaml")
        if not source.exists():
            console.print("[red]config.example.yaml not found[/red]")
            raise typer.Exit(code=1)
        config_text = source.read_text(encoding="utf-8")
    else:
        console.print(f"[red]Unknown preset: {preset}. Use 'minimal' or 'full'[/red]")
        raise typer.Exit(code=2)

    Path(out).write_text(config_text, encoding="utf-8")
    console.print(f"[green]Config written to {out}[/green] (preset: {preset})")


MINIMAL_CONFIG = """
# Vindex minimal configuration — uncomment and adjust as needed
scan:
  modules: ["sql"]          # sql, files, logs, evtx
  # tables: ["*"]
  # batch_size: 10000

database:
  uri: "sqlite:///target.db"
  # type: postgresql
  # host: localhost
  # username: vindex
  # password: ${ENV:DB_PASSWORD}
  # database: app

files:
  paths: []                 # e.g. ["/var/www", "/tmp/uploads"]
  exclude: ["**/.git/**", "**/node_modules/**"]
  max_file_size: 67108864

logs:
  paths: []                 # e.g. ["/var/log/nginx/*.log"]
  format: auto
  sigma_dirs: ["rules/external/sigma", "rules/internal/web-logs"]

rules:
  yara_dirs: ["rules/internal/yara", "rules/external/yara"]
  sigma_dirs: ["rules/external/sigma"]
  cache_dir: "~/.cache/vindex/rules"

iocs:
  dirs: ["rules/external/iocs"]

update:
  sigma_dest: "rules/external/sigma"
  yara_dest: "rules/external/yara"
  hayabusa_dest: "rules/external/hayabusa"
  extra_rules_dir: "rules/external/extra"
  ioc_dir: "rules/external/iocs"
  feeds:
    - tweetfeed
    - c2intel-domains
    - c2intel-ips
    - et-compromised
    - spamhaus-drop
    - openphish
  standard_sources: true

output:
  handlers:
    - type: console
    - type: html
      path: "results/scan_${TIMESTAMP}.html"
""".strip() + "\n"


@app.command(hidden=True)
def list_tables(
    db_uri: Annotated[
        str | None, typer.Option("--db-uri", help="Database URI", callback=_consume_help_value)
    ] = None,
    config: Annotated[
        str | None, typer.Option(
            "--config",
            "-c",
            help="Config file (YAML)",
            callback=_consume_help_value,
        )
    ] = None,
    tables: Annotated[
        str | None, typer.Option(
            "--tables",
            help="Comma-separated table patterns to include",
            callback=_consume_help_value,
        )
    ] = None,
    exclude_tables: Annotated[
        str | None,
        typer.Option(
            "--exclude-tables",
            help="Comma-separated table patterns to exclude",
            callback=_consume_help_value
        )
    ] = None,
    schema: Annotated[
        str | None, typer.Option(
            "--schema",
            help="Database schema to inspect",
            callback=_consume_help_value,
        )
    ] = None,
    output_format: Annotated[
        str, typer.Option(
            "--format",
            help="Output format: text, json",
            callback=_consume_help_value,
        )
    ] = "text",
) -> None:
    """Show tables and columns in a database."""

    async def _list() -> None:
        db_config = load_config(config).database if config else None
        database = create_database(db_uri, db_config)
        connection = await database.connect(db_uri, db_config)
        try:
            table_list = await database.list_tables(connection, schema)
            if not table_list:
                if output_format == "json":
                    console.print("[]")
                else:
                    console.print("[yellow]No tables found[/yellow]")
                return

            include_patterns = (
                [t.strip() for t in tables.split(",") if t.strip()] if tables else None
            )
            exclude_patterns = (
                [t.strip() for t in exclude_tables.split(",") if t.strip()]
                if exclude_tables
                else None
            )

            import fnmatch
            def matches(name: str) -> bool:
                if include_patterns and not any(fnmatch.fnmatch(name, p) for p in include_patterns):
                    return False
                if exclude_patterns and any(fnmatch.fnmatch(name, p) for p in exclude_patterns):
                    return False
                return True

            filtered = [t for t in table_list if matches(t)]

            if output_format == "json":
                import json
                result = []
                for table in filtered:
                    columns = await database.get_columns(connection, table, schema)
                    result.append({
                        "table": table,
                        "schema": schema,
                        "columns": [
                            {
                                "name": c.name,
                                "type": c.type,
                                "is_primary_key": c.is_primary_key,
                                "is_nullable": c.is_nullable,
                            }
                            for c in columns
                        ]
                    })
                console.print(json.dumps(result, indent=2))
            else:
                for table in filtered:
                    columns = await database.get_columns(connection, table, schema)
                    console.print(f"\n[bold]{table}[/bold] ({len(columns)} column(s))")
                    for column in columns:
                        flags = ""
                        if column.is_primary_key:
                            flags += " [PK]"
                        if column.is_nullable:
                            flags += " NULL"
                        console.print(f"  {column.name} ({column.type}){flags}")
        finally:
            await connection.close()

    _run_async(_list())

@app.command(help="Scan database, files, and/or logs against configured rules and IOCs.")
def scan(
    # --- General -----------------------------------------------------------
    config: Annotated[
        str | None,
        typer.Option(
            "--config",
            "-c",
            help="Path to a YAML configuration file. When omitted, Vindex looks for "
            "config.yaml in the current directory.",
            rich_help_panel="Generale",
        ),
    ] = None,
    persistent: Annotated[
        bool,
        typer.Option(
            "--persistent/--no-persistent",
            help="Use the global configuration in ~/.config/vindex and the "
            "definitions (rules/IOC) in ~/.local/vindex. When they are missing or "
            "stale, the first run asks whether to download them (full persistent "
            "install). Enabled by default; pass --no-persistent to disable.",
            rich_help_panel="Generale",
        ),
    ] = True,
    modules: Annotated[
        str | None,
        typer.Option(
            "--modules",
            help="Comma-separated modules to run: sql, files, logs, evtx. Defaults to what the "
            "config enables; CLI targets (--files/--logs/--evtx/--db-uri) "
            "auto-enable their module.",
            rich_help_panel="Generale",
        ),
    ] = None,
    internal: Annotated[
        list[str] | None,
        typer.Option(
            "--internal",
            "--internal-network",
            help="Internal/NAT CIDR treated as local by Sigma local-IP filters and "
            "export anomaly analysis (repeatable or comma-separated, e.g. "
            "--internal 10.0.0.0/8). Overrides network.internal from config.",
            rich_help_panel="Generale",
        ),
    ] = None,
    auto: Annotated[
        list[str] | None,
        typer.Option(
            "--auto",
            help="File or directory to auto-classify and scan (repeatable): EVTX "
            "files, log files and other files are routed to the evtx, logs and "
            "files modules respectively; ransom notes and encrypted-file suffixes "
            "enable the ransomware module on their target tree. Databases are not "
            "auto-detected (use --db-uri).",
            callback=_consume_help_value,
            rich_help_panel="Generale",
        ),
    ] = None,
    # --- Database ----------------------------------------------------------
    db_uri: Annotated[
        str | None,
        typer.Option(
            "--db-uri",
            help="Override the database URI (e.g. sqlite:///target.db, "
            "postgresql://user:pass@host/db, "
            "mysql+pymysql://user:pass@host:3306/db). Enables the sql module.",
            callback=_consume_help_value,
            rich_help_panel="Database",
        ),
    ] = None,
    tables: Annotated[
        str | None,
        typer.Option(
            "--tables",
            help="Comma-separated table names to include in the scan.",
            rich_help_panel="Database",
        ),
    ] = None,
    exclude_tables: Annotated[
        str | None,
        typer.Option(
            "--exclude-tables",
            help="Comma-separated table name patterns (fnmatch) to skip.",
            rich_help_panel="Database",
        ),
    ] = None,
    # --- Files -------------------------------------------------------------
    files: Annotated[
        list[str] | None,
        typer.Option(
            "--files",
            help="File or directory to scan (repeatable). Replaces the configured "
            "file paths and auto-enables the files module.",
            callback=_consume_help_value,
            rich_help_panel="File",
        ),
    ] = None,
    files_exclude: Annotated[
        list[str] | None,
        typer.Option(
            "--files-exclude",
            help="Exclude patterns for files (repeatable, e.g. **/.git/**)",
            rich_help_panel="File",
        ),
    ] = None,
    files_max_size: Annotated[
        int | None,
        typer.Option(
            "--files-max-size",
            help="Maximum file size in bytes to scan (overrides config).",
            rich_help_panel="File",
        ),
    ] = None,
    files_follow_symlinks: Annotated[
        bool | None,
        typer.Option(
            "--files-follow-symlinks/--no-files-follow-symlinks",
            help="Follow symbolic links when scanning files.",
            rich_help_panel="File",
        ),
    ] = None,
    files_yara_fast: Annotated[
        bool | None,
        typer.Option(
            "--files-yara-fast/--no-files-yara-fast",
            help="Fast YARA mode: skip string offsets (faster, less detail).",
            rich_help_panel="File",
        ),
    ] = None,
    files_yara_timeout: Annotated[
        int | None,
        typer.Option(
            "--files-yara-timeout",
            help="Per-file YARA timeout in seconds (0 = no limit).",
            rich_help_panel="File",
        ),
    ] = None,
    # --- Logs --------------------------------------------------------------
    logs: Annotated[
        list[str] | None,
        typer.Option(
            "--logs",
            help="Log file, directory or glob to scan (repeatable). Replaces the "
            "configured log paths and auto-enables the logs module.",
            callback=_consume_help_value,
            rich_help_panel="Log",
        ),
    ] = None,
    logs_exclude: Annotated[
        list[str] | None,
        typer.Option(
            "--logs-exclude",
            help="Exclude patterns for logs (repeatable).",
            rich_help_panel="Log",
        ),
    ] = None,
    logs_format: Annotated[
        str | None,
        typer.Option(
            "--logs-format",
            help="Log format: auto, apache, nginx, json, syslog, kv, raw, csv.",
            rich_help_panel="Log",
        ),
    ] = None,
    logs_sigma_dirs: Annotated[
        list[str] | None,
        typer.Option(
            "--logs-sigma-dirs",
            help="Sigma rule directories for logs (repeatable, replaces config).",
            rich_help_panel="Log",
        ),
    ] = None,
    # --- EVTX --------------------------------------------------------------
    evtx: Annotated[
        list[str] | None,
        typer.Option(
            "--evtx",
            help="Windows Event Log file (.evtx), directory or glob to scan (repeatable). "
            "Replaces the configured evtx paths and auto-enables the evtx module.",
            callback=_consume_help_value,
            rich_help_panel="EVTX",
        ),
    ] = None,
    evtx_exclude: Annotated[
        list[str] | None,
        typer.Option(
            "--evtx-exclude",
            help="Exclude patterns for EVTX files (repeatable).",
            rich_help_panel="EVTX",
        ),
    ] = None,
    since: Annotated[
        str | None,
        typer.Option(
            "--since",
            help="Keep only events at or after this ISO-8601 time (naive = UTC). "
            "Off by default.",
            rich_help_panel="EVTX",
        ),
    ] = None,
    until: Annotated[
        str | None,
        typer.Option(
            "--until",
            help="Keep only events at or before this ISO-8601 time (naive = UTC). "
            "Off by default.",
            rich_help_panel="EVTX",
        ),
    ] = None,
    ransomware: Annotated[
        list[str] | None,
        typer.Option(
            "--ransomware",
            help="Directory tree to inspect for ransom notes and encrypted-file "
            "suffixes (repeatable). Notes are hashed; identifiers become IOCs.",
            rich_help_panel="Ransomware",
        ),
    ] = None,
    exports: Annotated[
        list[str] | None,
        typer.Option(
            "--exports",
            help="Network/auth export (CSV or key=value, an extract of logs; repeatable "
            "or a directory). Anomalies and IOCs are reported as informational context.",
            rich_help_panel="Exports",
        ),
    ] = None,
    external_events: Annotated[
        list[str] | None,
        typer.Option(
            "--external-events",
            help="Event export from another tool (Wazuh/Elastic CSV, Hayabusa-style "
            "timeline; repeatable). Events also present in EVTX are discarded, the "
            "others are findings.",
            rich_help_panel="EVTX",
        ),
    ] = None,
    timeline: Annotated[
        str | None,
        typer.Option(
            "--timeline",
            help="Export a DFIR timeline CSV (Timesketch-compatible). Give a path, or "
            "'auto' for <output_dir>/scan_<ts>_timeline.csv.",
            rich_help_panel="Timeline & custody",
        ),
    ] = None,
    timeline_scope: Annotated[
        str | None,
        typer.Option(
            "--timeline-scope",
            help="'all' exports every record in the time window; 'matches' only "
            "records with a finding.",
            rich_help_panel="Timeline & custody",
        ),
    ] = None,
    plaso: Annotated[
        str | None,
        typer.Option(
            "--plaso",
            help="Also export the timeline in plaso log2timeline (L2T) CSV "
            "format. Give a path, or 'auto' for <output_dir>/scan_<ts>_plaso.csv.",
            rich_help_panel="Timeline & custody",
        ),
    ] = None,
    no_manifest: Annotated[
        bool,
        typer.Option(
            "--no-manifest",
            help="Do not write the chain-of-custody manifest and run record.",
            rich_help_panel="Timeline & custody",
        ),
    ] = False,
    # --- Common scan behaviour ---------------------------------------------
    batch_size: Annotated[
        int | None,
        typer.Option(
            "--batch-size",
            help="Rows per database batch (default: from config).",
            rich_help_panel="Behavior",
        ),
    ] = None,
    workers: Annotated[
        int | None,
        typer.Option(
            "--workers",
            help="Parallel workers (default: from config).",
            rich_help_panel="Behavior",
        ),
    ] = None,
    resume: Annotated[
        bool | None,
        typer.Option(
            "--resume/--no-resume",
            help="Resume from the last checkpoint if a previous scan was interrupted.",
            rich_help_panel="Behavior",
        ),
    ] = None,
    yara_engine: Annotated[
        str | None,
        typer.Option(
            "--yara-engine",
            help=(
                "YARA engine: auto (default; hybrid yara-x + yara-python fallback), "
                "yara-python (legacy only), yara-x (Rust only)."
            ),
            rich_help_panel="Behavior",
        ),
    ] = None,
    output: Annotated[
        list[str] | None,
        typer.Option(
            "--output",
            help="Output handler as type[:path] (appends to config). Prefix with @ to "
            "replace that handler (e.g. @html). Repeatable.",
            callback=_consume_help_value,
            rich_help_panel="Output",
        ),
    ] = None,
    output_replace: Annotated[
        bool,
        typer.Option(
            "--output-replace",
            help="Replace all configured output handlers with the CLI ones.",
            rich_help_panel="Output",
        ),
    ] = False,
    no_cache: Annotated[
        bool,
        typer.Option(
            "--no-cache",
            help="Ignore the compiled-rule cache and recompile rules.",
            rich_help_panel="Behavior",
        ),
    ] = False,
    ai_report: Annotated[
        bool | None,
        typer.Option(
            "--ai-report/--no-ai-report",
            help="Enable/disable the pseudonymized AI report (dual .ai.* output files).",
            rich_help_panel="IA",
        ),
    ] = None,
    ai_suffix: Annotated[
        str | None,
        typer.Option(
            "--ai-suffix",
            help="File suffix for AI-targeted files (default: .ai).",
            rich_help_panel="IA",
        ),
    ] = None,
    dry_run: Annotated[
        bool,
        typer.Option(
            "--dry-run",
            help="Show the scan plan (modules, tables, paths) without scanning.",
            rich_help_panel="Behavior",
        ),
    ] = False,
    verbose: Annotated[
        bool,
        typer.Option(
            "--verbose",
            "-v",
            help="Show per-rule skip details and progress while scanning.",
            rich_help_panel="Behavior",
        ),
    ] = False,
) -> None:
    """Scan database, files, and/or logs against configured rules and IOCs.

    At least one module (sql, files, logs, evtx) must be enabled. When you point
    ``--db-uri``/``--files``/``--logs``/``--evtx``/``--auto`` at a target without
    a config file, Vindex enables only the relevant module(s) and skips the
    others (a quick, targeted scan). ``--auto PATH`` classifies directory
    contents (EVTX, logs, files); databases still need ``--db-uri``.

    Examples:

      vindex scan --db-uri sqlite:///target.db
      vindex scan --files /var/www --dry-run
      vindex scan --auto /evidence
      vindex scan --modules files,logs --logs /var/log/nginx/*.log --verbose
      vindex scan --output html:results/scan.html --yara-engine yara-x
    """

    async def _scan() -> None:
        settings = load_config(config)
        # Persistent mode: global config in ~/.config/vindex and definitions
        # (rules/IOC) in ~/.local/vindex. Enabled by default.
        # The persistent dirs are prepended to the existing local paths
        # (rules/external/...) without ever overriding them. If the definitions
        # are missing or stale, an interactive terminal is asked whether to
        # download them before the scan; otherwise the scan continues with a
        # warning and the local paths.
        if persistent:
            root = persistent_root(settings)
            status = component_status(settings)
            not_ok = {k: v for k, v in status.items() if v != "ok"}
            if not_ok and _interactive_terminal():
                parts = ", ".join(f"{k} ({v})" for k, v in not_ok.items())
                if typer.confirm(
                    f"Persistent data not available: {parts}. "
                    f"Download now into {root} (full installation)?",
                    default=True,
                ):
                    console.print("[bold]Downloading rules...[/]")
                    results = install_persistent(settings, only="all")
                    for result in results:
                        if result.ok:
                            console.print(
                                f"[green]OK[/] {result.name} ({result.count})"
                            )
                        else:
                            console.print(
                                f"[red]ERR[/] {result.name}: {result.error}"
                            )
                    status = component_status(settings)
                    not_ok = {k: v for k, v in status.items() if v != "ok"}
                    if not_ok:
                        parts = ", ".join(f"{k} ({v})" for k, v in not_ok.items())
                        console.print(
                            f"[yellow]Still not available after download: {parts}[/yellow]"
                        )
            if not_ok:
                parts = ", ".join(f"{k} ({v})" for k, v in not_ok.items())
                console.print(
                    f"[yellow]Persistent data not available: {parts}.[/yellow] "
                    f"Using local paths (rules/external/). Run "
                    f"`vindex update` to download the definitions "
                    f"into {root}."
                )
            if yara_dir(settings).exists():
                settings.rules.yara_dirs = [str(yara_dir(settings)), *settings.rules.yara_dirs]
                if settings.evtx.yara_dirs:
                    settings.evtx.yara_dirs = [
                        str(yara_dir(settings)),
                        *settings.evtx.yara_dirs,
                    ]
            extra_yara = extra_dir(settings) / "yara"
            if extra_yara.exists():
                settings.rules.yara_dirs = [str(extra_yara), *settings.rules.yara_dirs]
                if settings.evtx.yara_dirs:
                    settings.evtx.yara_dirs = [str(extra_yara), *settings.evtx.yara_dirs]
            if sigma_dir(settings).exists():
                settings.rules.sigma_dirs = [str(sigma_dir(settings)), *settings.rules.sigma_dirs]
                settings.logs.sigma_dirs = [
                    str(sigma_dir(settings)),
                    *settings.logs.sigma_dirs,
                ]
            extra_sigma = extra_dir(settings) / "sigma"
            if extra_sigma.exists():
                settings.rules.sigma_dirs = [str(extra_sigma), *settings.rules.sigma_dirs]
                settings.logs.sigma_dirs = [str(extra_sigma), *settings.logs.sigma_dirs]
            if hayabusa_dir(settings).exists():
                settings.evtx.hayabusa_dirs = [
                    str(hayabusa_dir(settings)),
                    *settings.evtx.hayabusa_dirs,
                ]
            if ioc_dir(settings).exists():
                settings.iocs.dirs = [str(ioc_dir(settings)), *settings.iocs.dirs]
            if whitelist_dir(settings).exists():
                settings.iocs.whitelist_dirs = [
                    str(whitelist_dir(settings)),
                    *settings.iocs.whitelist_dirs,
                ]
            if internal_dir(settings).is_dir():
                # Point every path that falls back to the package-bundled
                # internal rules at the persistent copy instead, so the tool
                # works even if the package (or the source repo) disappears.
                settings.rules.yara_dirs = remap_internal_paths(settings.rules.yara_dirs, settings)
                settings.rules.yara_db_dirs = remap_internal_paths(
                    settings.rules.yara_db_dirs, settings
                )
                settings.rules.sigma_dirs = remap_internal_paths(
                    settings.rules.sigma_dirs, settings
                )
                settings.rules.python_dirs = remap_internal_paths(
                    settings.rules.python_dirs, settings
                )
                settings.scenarios.dirs = remap_internal_paths(settings.scenarios.dirs, settings)
                settings.logs.sigma_dirs = remap_internal_paths(
                    settings.logs.sigma_dirs, settings
                )
                settings.evtx.extra_sigma_dirs = remap_internal_paths(
                    settings.evtx.extra_sigma_dirs, settings
                )
                settings.evtx.yara_dirs = remap_internal_paths(
                    settings.evtx.yara_dirs, settings
                )
            console.print(f"[dim]Persistent mode: {root}[/dim]")
        if ai_report is not None:
            settings.pseudonymization.enabled = ai_report
        if ai_suffix:
            settings.pseudonymization.ai_suffix = ai_suffix
        if modules:
            settings.scan.modules = [
                module.strip() for module in modules.split(",") if module.strip()
            ]
        if internal is not None:
            networks: list[str] = []
            for value in internal:
                networks.extend(part.strip() for part in value.split(",") if part.strip())
            settings.network.internal = networks
        # Files: replace paths (like --db-uri), auto-enable module
        if files is not None:
            settings.files.paths = list(files)
            if files and "files" not in settings.scan.modules:
                settings.scan.modules.append("files")
        if files_exclude is not None:
            settings.files.exclude = list(files_exclude)
        if files_max_size is not None:
            settings.files.max_file_size = files_max_size
        if files_follow_symlinks is not None:
            settings.files.follow_symlinks = files_follow_symlinks
        if files_yara_fast is not None:
            settings.files.yara_fast = files_yara_fast
        if files_yara_timeout is not None:
            settings.files.yara_timeout = files_yara_timeout
        # Logs: replace paths (like --db-uri), auto-enable module
        if logs is not None:
            settings.logs.paths = list(logs)
            if logs and "logs" not in settings.scan.modules:
                settings.scan.modules.append("logs")
        if logs_exclude is not None:
            settings.logs.exclude = list(logs_exclude)
        if logs_format is not None:
            settings.logs.format = logs_format
        if logs_sigma_dirs is not None:
            settings.logs.sigma_dirs = list(logs_sigma_dirs)
        # EVTX: replace paths (like --logs), auto-enable module
        if evtx is not None:
            settings.evtx.paths = list(evtx)
            if evtx and "evtx" not in settings.scan.modules:
                settings.scan.modules.append("evtx")
        if evtx_exclude is not None:
            settings.evtx.exclude = list(evtx_exclude)
        if since is not None:
            settings.evtx.since = since
        if until is not None:
            settings.evtx.until = until
        if external_events:
            settings.evtx.external_events = list(external_events)
        if exports:
            settings.exports.paths = list(exports)
        if ransomware:
            settings.ransomware.paths = list(ransomware)
        if timeline is not None:
            settings.timeline.enabled = True
            settings.timeline.path = "" if timeline.lower() == "auto" else timeline
        if timeline_scope is not None:
            settings.timeline.scope = timeline_scope
        if plaso is not None:
            settings.plaso.enabled = True
            settings.plaso.path = "" if plaso.lower() == "auto" else plaso
        if no_manifest:
            settings.custody.manifest = False
        if db_uri:
            settings.database.uri = db_uri
            if "sql" not in settings.scan.modules:
                settings.scan.modules.append("sql")
        # Auto mode: classify a directory/file set into evtx, logs and files.
        # Databases are never auto-detected (a URI carries engine/credentials).
        if auto:
            from vindex.core.autodetect import detect_targets

            detection = detect_targets(
                list(auto),
                exclude=[
                    *settings.files.exclude,
                    *settings.logs.exclude,
                    *settings.evtx.exclude,
                ],
            )
            explicit_modules = (
                [m.strip() for m in modules.split(",") if m.strip()] if modules else None
            )
            allowed = (
                set(explicit_modules)
                if explicit_modules is not None
                else {"files", "logs", "evtx"}
            )
            if detection.total == 0:
                message = (
                    "Auto-detect found no files under: "
                    + ", ".join(str(target) for target in auto)
                )
                if detection.errors:
                    message += (
                        " (path errors: " + "; ".join(detection.errors[:10]) + ")"
                    )
                raise VindexError(message)
            routing = [
                ("files", detection.files, settings.files.paths),
                ("logs", detection.logs, settings.logs.paths),
                ("evtx", detection.evtx, settings.evtx.paths),
            ]
            assigned = False
            for module, detected, target_paths in routing:
                if module not in allowed or not detected:
                    continue
                assigned = True
                target_paths.extend(str(path) for path in detected)
                if module not in settings.scan.modules:
                    settings.scan.modules.append(module)
            if detection.ransomware and (explicit_modules is None or "files" in allowed):
                for root in detection.ransomware:
                    if root not in settings.ransomware.paths:
                        settings.ransomware.paths.append(root)
                console.print(
                    f"[bold]Auto-detect[/bold]: ransomware indicators found in "
                    f"{len(detection.ransomware)} tree(s) — ransomware module enabled"
                )
            console.print(
                f"[bold]Auto-detect[/bold]: {len(detection.evtx)} evtx · "
                f"{len(detection.logs)} log(s) · {len(detection.files)} other file(s)"
            )
            if detection.errors:
                console.print(
                    f"[red]Auto-detect: {len(detection.errors)} path error(s)[/red]"
                )
                for error in detection.errors[:20]:
                    console.print(f"  - {error}")
            if verbose or dry_run:
                for module, detected, _target_paths in routing:
                    if module not in allowed or not detected:
                        continue
                    shown = detected[:20]
                    console.print(f"  {module}: {len(detected)} file(s)")
                    for path in shown:
                        console.print(f"    {path}")
                    if len(detected) > len(shown):
                        console.print(f"    … +{len(detected) - len(shown)} more")
            if not assigned:
                raise VindexError(
                    "Auto-detect found files but none belong to the selected "
                    f"module(s): {', '.join(sorted(allowed))}"
                )
        # Quick scans: when the user targets files and/or logs on the CLI
        # without a database, drop the default `sql` module (there is nothing
        # to connect to). A configured database keeps the sql module enabled.
        database_configured = bool(settings.database.uri) or bool(settings.database.type)
        if (
            "sql" in settings.scan.modules
            and not database_configured
            and (
                "files" in settings.scan.modules
                or "logs" in settings.scan.modules
                or "evtx" in settings.scan.modules
            )
        ):
            settings.scan.modules = [m for m in settings.scan.modules if m != "sql"]
        if tables:
            settings.scan.tables = [t.strip() for t in tables.split(",") if t.strip()]
        if exclude_tables:
            settings.scan.exclude_tables = [
                t.strip() for t in exclude_tables.split(",") if t.strip()
            ]
        if batch_size is not None:
            settings.scan.batch_size = batch_size
        if workers is not None:
            settings.scan.max_workers = workers
        if resume is not None:
            settings.scan.resume = resume
        if yara_engine is not None:
            settings.scan.yara_engine = yara_engine

        if output:
            # Build a dict of CLI handlers by type for deduplication
            # @type means "this handler is part of the replacement set" (selective replace)
            cli_handlers = {}
            replace_mode = False
            for spec in output:
                handler_type, _, handler_path = spec.partition(":")
                if handler_type.startswith("@"):
                    replace_mode = True
                    handler_type = handler_type[1:]
                cli_handlers[handler_type] = handler_path or None

            if output_replace or replace_mode:
                # Replace mode: only the specified handlers (all for
                # --output-replace, @-prefixed for @).
                if output_replace:
                    settings.output.handlers = [
                        OutputHandlerConfig(type=ht, path=hp) for ht, hp in cli_handlers.items()
                    ]
                else:
                    # Selective replace: only keep @-prefixed handlers
                    settings.output.handlers = [
                        OutputHandlerConfig(type=ht, path=hp) for ht, hp in cli_handlers.items()
                    ]
            else:
                # Merge: start with config handlers not overridden by CLI
                merged = [
                    h for h in settings.output.handlers
                    if h.type not in cli_handlers
                ]
                # Add CLI handlers (override or new)
                merged.extend(
                    OutputHandlerConfig(type=ht, path=hp) for ht, hp in cli_handlers.items()
                )
                settings.output.handlers = merged

        scanner = Scanner(settings, use_cache=not no_cache, verbose=verbose)

        if dry_run:
            console.print(
                f"[bold]Dry run[/bold] — modules: {', '.join(settings.scan.modules)}"
            )
            if "sql" in settings.scan.modules:
                await scanner.connect()
                specs = await scanner.discover_tables()
                console.print(f"  SQL: {len(specs)} table(s) to scan:")
                for spec in specs:
                    prefix = f"{spec.schema}." if spec.schema else ""
                    console.print(
                        f"  - {prefix}{spec.name}: ~{spec.row_count} rows, "
                        f"{len(spec.columns)} columns"
                    )
            if "files" in settings.scan.modules:
                console.print(f"  files: {', '.join(settings.files.paths) or '(no paths)'}")
            if "logs" in settings.scan.modules:
                console.print(f"  logs: {', '.join(settings.logs.paths) or '(no paths)'}")
            if "evtx" in settings.scan.modules:
                console.print(f"  evtx: {', '.join(settings.evtx.paths) or '(no paths)'}")
            if settings.ransomware.paths:
                console.print(
                    f"  ransomware: {', '.join(settings.ransomware.paths) or '(no paths)'}"
                )
            internal_networks = list(
                dict.fromkeys([*settings.network.internal, *settings.exports.internal])
            )
            if internal_networks:
                console.print(f"  internal networks: {', '.join(internal_networks)}")
            await scanner.close()
            return

        results = await scanner.scan()

        total_matches = sum(len(r.matches) for r in results)
        total_rows = sum(r.rows_scanned for r in results)
        console.print(
            f"\n[bold green]Scan complete[/bold green]: "
            f"{total_rows:,} item(s) scanned, {total_matches:,} match(es)"
        )
        if scanner.output_files:
            console.print("[bold]Report files:[/bold]")
            for htype, hpath in scanner.output_files:
                console.print(f"  {htype.capitalize()}: {hpath}")
        else:
            results_dir = Path(settings.output.output_dir).expanduser()
            if results_dir.exists() or total_matches:
                console.print(
                    f"[dim]Results: {results_dir}[/dim]"
                )

        severity: dict[str, int] = {}
        sources = {
            "database": 0,
            "files": 0,
            "logs": 0,
            "evtx": 0,
            "ransomware": 0,
            "scenarios": 0,
            "external": 0,
        }
        db_tables = 0
        db_with_findings: list[ScanResult] = []
        for result in results:
            table = result.table or ""
            if table == "files":
                sources["files"] += len(result.matches)
            elif table == "logs":
                sources["logs"] += len(result.matches)
            elif table == "evtx":
                sources["evtx"] += len(result.matches)
            elif table == "ransomware":
                sources["ransomware"] += len(result.matches)
            elif table.startswith("scenario:"):
                sources["scenarios"] += len(result.matches)
            elif table.startswith("external:"):
                sources["external"] += len(result.matches)
            else:
                if table:
                    db_tables += 1
                sources["database"] += len(result.matches)
                if result.matches:
                    db_with_findings.append(result)
            for match in result.matches:
                severity[match.severity] = severity.get(match.severity, 0) + 1
            if result.errors:
                prefix = f"{result.schema}." if result.schema else ""
                console.print(
                    f"[red]{prefix}{result.table}: {len(result.errors)} error(s)[/red]"
                )
                for error in result.errors:
                    console.print(f"  - {error}")

        sev_line = "  ".join(
            f"{name} {severity[name]:,}"
            for name in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
            if severity.get(name)
        )
        if sev_line:
            console.print(f"[bold]By severity:[/bold] {sev_line}")
        console.print(
            f"[bold]By source:[/bold] database {sources['database']:,}"
            f" · files {sources['files']:,} · logs {sources['logs']:,}"
            + (f" · evtx {sources['evtx']:,}" if sources["evtx"] else "")
            + (f" · ransomware {sources['ransomware']:,}" if sources["ransomware"] else "")
            + (f" · scenarios {sources['scenarios']:,}" if sources["scenarios"] else "")
            + (f" · external {sources['external']:,}" if sources["external"] else "")
        )

        # Only tables with findings, highest first: the full table list is long
        # and buries the results that matter.
        db_with_findings.sort(key=lambda r: len(r.matches), reverse=True)
        if db_with_findings:
            console.print(
                f"[bold]Database tables with findings[/bold] "
                f"({len(db_with_findings)} of {db_tables}):"
            )
            limit = 40
            for result in db_with_findings[:limit]:
                prefix = f"{result.schema}." if result.schema else ""
                console.print(
                    f"  {prefix}{result.table}: {len(result.matches):,} match(es)"
                    f" ({result.rows_scanned:,} rows)"
                )
            remaining = len(db_with_findings) - limit
            if remaining > 0:
                console.print(f"  … +{remaining} more table(s) with findings")

    _run_async(_scan())


@app.command()
def logins(
    paths: Annotated[
        list[str] | None,
        typer.Argument(
            help="Log file, directory, glob or .evtx to inspect (repeatable). "
            "Defaults to logs.paths from the configuration.",
            show_default=False,
        ),
    ] = None,
    config: Annotated[
        str | None,
        typer.Option(
            "--config",
            "-c",
            help="YAML configuration file (defaults are used when absent).",
            callback=_consume_help_value,
        ),
    ] = None,
    log_format: Annotated[
        str,
        typer.Option(
            "--format",
            "-f",
            help="Log format override: auto, syslog, firewall, openvpn, cisco_asa, "
            "pfsense, paloalto, csv, json, kv, ... (default: auto).",
            callback=_consume_help_value,
        ),
    ] = "auto",
    kind: Annotated[
        list[str] | None,
        typer.Option(
            "--kind",
            help="Category filter: admin, vpn, system (repeatable or comma-separated; "
            "default: all).",
            callback=_consume_help_value,
        ),
    ] = None,
    status: Annotated[
        list[str] | None,
        typer.Option(
            "--status",
            help="Status filter: success, failure, logout (repeatable or "
            "comma-separated; default: all).",
            callback=_consume_help_value,
        ),
    ] = None,
    since: Annotated[
        str | None,
        typer.Option(
            "--since",
            help="Keep only events at or after this ISO-8601 time (naive = UTC).",
            callback=_consume_help_value,
        ),
    ] = None,
    until: Annotated[
        str | None,
        typer.Option(
            "--until",
            help="Keep only events at or before this ISO-8601 time (naive = UTC).",
            callback=_consume_help_value,
        ),
    ] = None,
    exclude: Annotated[
        list[str] | None,
        typer.Option(
            "--exclude",
            help="Exclude glob pattern for input paths (repeatable).",
            callback=_consume_help_value,
        ),
    ] = None,
    output: Annotated[
        str | None,
        typer.Option(
            "--output",
            "-o",
            help="Write a standalone report (.html, .csv or .json; format inferred "
            "from the suffix unless --report-format is set).",
            callback=_consume_help_value,
        ),
    ] = None,
    report_format: Annotated[
        str | None,
        typer.Option(
            "--report-format",
            help="Standalone report format: html, csv, json.",
            callback=_consume_help_value,
        ),
    ] = None,
    title: Annotated[
        str | None,
        typer.Option(
            "--title",
            help="Title shown in the HTML report.",
            callback=_consume_help_value,
        ),
    ] = None,
    max_events: Annotated[
        int,
        typer.Option(
            "--max-events",
            help="Maximum login events rendered in the HTML report (0 = unlimited).",
            callback=_consume_help_value,
        ),
    ] = 5000,
) -> None:
    """Extract admin, VPN and system logins from logs on demand (no rules)."""

    from rich.table import Table

    from vindex.core.logins import (
        KINDS,
        LOG_FORMATS,
        STATUSES,
        collect_login_events,
        split_choices,
        summarize_login_events,
    )
    from vindex.core.timewindow import parse_bound
    from vindex.output.login_report import infer_report_format, write_login_report

    try:
        settings = load_config(config)
    except (OSError, ValueError, VindexError) as exc:
        console.print(f"[red]Error: {exc}[/red]")
        raise typer.Exit(code=1) from None

    fmt = (log_format or "auto").strip().lower()
    if fmt not in LOG_FORMATS:
        console.print(
            f"[red]Error: unknown log format {log_format!r}. "
            f"Available: {', '.join(sorted(LOG_FORMATS))}[/red]"
        )
        raise typer.Exit(code=1)

    try:
        kind_filter = split_choices(kind, KINDS, "kind")
        status_filter = split_choices(status, STATUSES, "status")
        since_dt = parse_bound(since, "--since")
        until_dt = parse_bound(until, "--until")
        if output:
            infer_report_format(output, report_format)
    except (ValueError, VindexError) as exc:
        console.print(f"[red]Error: {exc}[/red]")
        raise typer.Exit(code=1) from None

    target_paths = list(paths or [])
    if not target_paths:
        target_paths = list(settings.logs.paths)
    if not target_paths:
        console.print(
            "[red]Error: no log path given. Pass one or more paths or set "
            "logs.paths in the configuration.[/red]"
        )
        raise typer.Exit(code=1)

    exclude_patterns = list(settings.logs.exclude) + list(exclude or [])
    report = collect_login_events(
        target_paths,
        fmt=fmt,
        exclude=exclude_patterns,
        kinds=kind_filter,
        statuses=status_filter,
        since=since_dt,
        until=until_dt,
        config=settings.logs,
    )
    summary = summarize_login_events(report.events)

    if report.errors:
        for error in report.errors[:20]:
            err_console.print(f"[yellow]warning: {error}[/yellow]")
        if len(report.errors) > 20:
            err_console.print(
                f"[yellow]warning: {len(report.errors) - 20} more error(s) "
                "not shown[/yellow]"
            )
        if report.files_scanned == 0:
            console.print("[red]Error: no readable log files were found.[/red]")
            raise typer.Exit(code=1)

    console.print(
        f"[bold]Login extraction:[/bold] {summary['total']:,} event(s) from "
        f"{report.files_scanned:,} file(s) ({report.lines_scanned:,} record(s) scanned)"
    )

    if summary["total"] == 0:
        console.print("[yellow]No login events found.[/yellow]")
    else:
        kind_table = Table(title="By category", title_justify="left")
        kind_table.add_column("Category")
        kind_table.add_column("Total", justify="right")
        kind_table.add_column("Success", justify="right")
        kind_table.add_column("Failure", justify="right")
        kind_table.add_column("Logout", justify="right")
        labels = {"admin": "Administrative", "vpn": "VPN", "system": "System"}
        for name in KINDS:
            stats = summary["by_kind"].get(name) or {}
            if not stats.get("total"):
                continue
            kind_table.add_row(
                labels.get(name, name),
                f"{stats.get('total', 0):,}",
                f"{stats.get('success', 0):,}",
                f"{stats.get('failure', 0):,}",
                f"{stats.get('logout', 0):,}",
            )
        console.print(kind_table)

        accounts_table = Table(title="Accounts", title_justify="left")
        accounts_table.add_column("User")
        accounts_table.add_column("Category")
        accounts_table.add_column("Success", justify="right")
        accounts_table.add_column("Failure", justify="right")
        accounts_table.add_column("Logout", justify="right")
        accounts_table.add_column("Last seen")
        accounts_table.add_column("Sources")
        accounts_table.add_column("Hosts")
        accounts_table.add_column("Services")
        accounts = summary.get("accounts", [])
        for account in accounts[:25]:
            accounts_table.add_row(
                str(account.get("user") or "(unknown)"),
                labels.get(str(account.get("kind")), str(account.get("kind"))),
                f"{account.get('success', 0):,}",
                f"{account.get('failure', 0):,}",
                f"{account.get('logout', 0):,}",
                str(account.get("last_seen") or "")[:19],
                ", ".join(account.get("sources") or [])[:60],
                ", ".join(account.get("hosts") or [])[:40],
                ", ".join(account.get("services") or [])[:40],
            )
        if accounts:
            console.print(accounts_table)
            if len(accounts) > 25:
                console.print(f"  … +{len(accounts) - 25} more account(s)")

    if output:
        try:
            out_path, report_fmt = write_login_report(
                output,
                report.events,
                summary=summary,
                target=", ".join(target_paths),
                report_format=report_format,
                title=title,
                max_events=max_events,
            )
        except (OSError, ValueError) as exc:
            console.print(f"[red]Error: {exc}[/red]")
            raise typer.Exit(code=1) from None
        console.print(
            f"[green]{report_fmt.upper()} report[/green] {summary['total']:,} "
            f"event(s) -> {out_path}"
        )


@app.command()
def scenarios(
    config: Annotated[
        str | None, typer.Option(
            "--config",
            "-c",
            help="Config file (YAML)",
            callback=_consume_help_value,
        )
    ] = None,
    check: Annotated[
        bool, typer.Option("--check", help="Validate every scenario query")
    ] = False,
    severity: Annotated[
        str | None,
        typer.Option(
            "--severity", help="Filter by severity: LOW, MEDIUM, HIGH, CRITICAL"
        )
    ] = None,
    tags: Annotated[
        str | None, typer.Option("--tags", help="Comma-separated tags to filter (AND match)")
    ] = None,
    enabled_only: Annotated[
        bool, typer.Option("--enabled-only/--all", help="Show only enabled scenarios")
    ] = True,
    names_only: Annotated[
        bool, typer.Option("--names-only", help="Output only scenario names (for scripting)")
    ] = False,
    output_format: Annotated[
        str, typer.Option(
            "--format",
            help="Output format: text, json",
            callback=_consume_help_value,
        )
    ] = "text",
) -> None:
    """List the read-only SQL correlation scenarios and optionally validate them."""

    try:
        settings = load_config(config)
        loaded = ScenarioLoader.load(settings)
    except (OSError, ValueError, VindexError) as exc:
        console.print(f"[red]Error: {exc}[/red]")
        raise typer.Exit(code=1) from None

    if not loaded:
        if output_format == "json":
            console.print("[]")
        else:
            console.print("[yellow]No scenarios configured.[/yellow]")
        return

    # Filter
    if severity:
        loaded = [s for s in loaded if s.severity.upper() == severity.upper()]
    if tags:
        tag_list = [t.strip() for t in tags.split(",") if t.strip()]
        loaded = [s for s in loaded if all(t in s.tags for t in tag_list)]
    if enabled_only:
        loaded = [s for s in loaded if s.enabled]

    failures = 0
    results = []

    for scenario in loaded:
        tables = ", ".join(f"{alias}={suffix}" for alias, suffix in scenario.tables.items())
        scenario_result = {
            "name": scenario.name,
            "description": scenario.description,
            "severity": scenario.severity,
            "tags": scenario.tags,
            "enabled": scenario.enabled,
            "tables": dict(scenario.tables),
            "source": scenario.source or "config",
            "queries": {
                "query": scenario.query,
                "mysql": scenario.mysql,
                "postgresql": scenario.postgresql,
                "sqlite": scenario.sqlite,
            },
            "limit": scenario.limit,
            "validation": {}
        }

        if names_only:
            if output_format == "text":
                console.print(scenario.name)
            continue

        if check:
            queries = {
                "query": scenario.query,
                "mysql": scenario.mysql,
                "postgresql": scenario.postgresql,
                "sqlite": scenario.sqlite,
            }
            for dialect, sql in queries.items():
                if not sql:
                    continue
                try:
                    validate_query(sql)
                    scenario_result["validation"][dialect] = {"valid": True}
                except VindexError as exc:
                    failures += 1
                    scenario_result["validation"][dialect] = {"valid": False, "error": str(exc)}
                    if output_format == "text":
                        console.print(f"  [red]{dialect}: {exc}[/red]")

        if output_format == "text" and not names_only:
            console.print(
                f"[bold]{scenario.name}[/bold] ({scenario.severity}) "
                f"tables: {tables or '-'} source: {scenario.source or 'config'}"
            )

        results.append(scenario_result)

    if output_format == "json":
        import json
        console.print(json.dumps({
            "scenarios": results,
            "total": len(results),
            "validation_failures": failures if check else 0
        }, indent=2))

    if check and failures:
        raise typer.Exit(code=1)

@app.command()
def test_rules(
    config: Annotated[str | None, typer.Option(
        "--config",
        "-c",
        help="Config file (YAML)",
        callback=_consume_help_value,
    )] = None,
    rules_dir: Annotated[
        str | None,
        typer.Option(
            "--rules-dir",
            help="Rules directory to validate (default: config rule dirs)",
            callback=_consume_help_value,
        ),
    ] = None,
    types: Annotated[
        str | None,
        typer.Option(
            "--type",
            help="Comma-separated rule types: yara, sigma, dsl, python",
            callback=_consume_help_value,
        ),
    ] = None,
    output_format: Annotated[
        str, typer.Option(
            "--format",
            help="Output format: text, json",
            callback=_consume_help_value,
        )
    ] = "text",
) -> None:
    """Validate rule syntax without scanning.

    By default, uses rule directories from config (rules.yara_dirs, rules.sigma_dirs, etc.).
    Use --rules-dir to override with a specific directory.
    Use --type to limit validation to specific rule types.
    """

    async def _test() -> None:
        settings = load_config(config)
        selected_types = (
            [t.strip() for t in types.split(",") if t.strip()]
            if types
            else ["yara", "sigma", "dsl", "python"]
        )

        # Determine directories to scan
        dirs: list[Path] = []
        if rules_dir:
            dirs.append(Path(rules_dir).expanduser())
        else:
            # Use config directories
            if "yara" in selected_types:
                dirs.extend(Path(d).expanduser() for d in settings.rules.yara_dirs)
            if "sigma" in selected_types:
                dirs.extend(Path(d).expanduser() for d in settings.rules.sigma_dirs)
            if "dsl" in selected_types:
                dirs.extend(Path(d).expanduser() for d in settings.rules.dsl_dirs)
            if "python" in selected_types:
                dirs.extend(Path(d).expanduser() for d in settings.rules.python_dirs)

        # Deduplicate while preserving order
        seen = set()
        unique_dirs = []
        for d in dirs:
            if d not in seen:
                seen.add(d)
                unique_dirs.append(d)

        errors = 0
        checked = 0
        results: list[dict] = []

        def check(kind: str, path: Path, loader) -> None:
            nonlocal errors, checked
            checked += 1
            try:
                loader(path)
                results.append({"type": kind, "path": str(path), "status": "ok", "error": None})
                if output_format == "text":
                    console.print(f"[green]OK[/green]   {kind:<6} {path}")
            except Exception as exc:  # rule errors are user-facing
                errors += 1
                results.append(
                    {"type": kind, "path": str(path), "status": "fail", "error": str(exc)}
                )
                if output_format == "text":
                    console.print(f"[red]FAIL[/red] {kind:<6} {path} — {exc}")

        yara = create_yara_engine(settings)
        sigma = SigmaEngine()
        dsl = DslEngine()
        python = PythonEngine()

        for base in unique_dirs:
            if not base.exists():
                if output_format == "text":
                    console.print(f"[yellow]Rules directory {base} does not exist[/yellow]")
                continue

            if "yara" in selected_types:
                for path in sorted(base.rglob("*.yar")) + sorted(base.rglob("*.yara")):
                    check(
                        "yara",
                        path,
                        lambda p: yara.compile(str(p)),
                    )
            if "sigma" in selected_types:
                for path in sorted(base.rglob("*.yml")) + sorted(base.rglob("*.yaml")):
                    check("sigma", path, lambda p: sigma.compile(str(p)))
            if "dsl" in selected_types:
                for path in sorted(base.rglob("*.json")):
                    check("dsl", path, lambda p: dsl.compile(p.read_text(encoding="utf-8")))
            if "python" in selected_types:
                for path in sorted(base.rglob("*.py")):
                    check("python", path, lambda p: python.compile(str(p)))

        if output_format == "json":
            import json
            console.print(json.dumps({
                "checked": checked,
                "errors": errors,
                "results": results
            }, indent=2))
        else:
            console.print(f"\n{checked} rule(s) checked, {errors} error(s)")

        if errors:
            raise typer.Exit(code=1)

    _run_async(_test())

def _perform_update(
    config: str | None,
    only: str,
    abusech_key: str | None,
    list_sources: bool,
    dry_run: bool = False,
    output_format: str = "text",
) -> None:
    """Shared implementation for ``update`` and ``update-all``."""

    try:
        settings = load_config(config)
    except (OSError, ValueError, VindexError) as exc:
        console.print(f"[red]Error: {exc}[/red]")
        raise typer.Exit(code=1) from None

    if only not in ("all", "base", "sources", "feeds", "emergency"):
        console.print(
            "[red]--only must be one of: base, sources, feeds, emergency, all[/red]"
        )
        raise typer.Exit(code=2)

    runner = UpdateRunner(settings)

    if list_sources:
        update_config = settings.update
        if output_format == "json":
            import json
            sources_list = []
            for source in runner.sources():
                sources_list.append({
                    "name": source.name,
                    "kind": source.kind,
                    "url": source.url,
                    "enabled": source.enabled,
                })
            console.print(json.dumps({
                "base": {
                    "sigma_dest": update_config.sigma_dest,
                    "yara_dest": update_config.yara_dest,
                    "hayabusa_dest": update_config.hayabusa_dest,
                },
                "extra_rules_dir": update_config.extra_rules_dir,
                "ioc_dir": update_config.ioc_dir,
                "feeds": update_config.feeds,
                "sources": sources_list,
            }, indent=2))
        else:
            console.print(
                f"[bold]base[/bold] sigma={update_config.sigma_dest} "
                f"yara={update_config.yara_dest} "
                f"hayabusa={update_config.hayabusa_dest}"
            )
            console.print(f"[bold]extra rules[/bold] {update_config.extra_rules_dir}")
            console.print(f"[bold]IOC dir[/bold] {update_config.ioc_dir}")
            console.print(f"[bold]feeds[/bold] {', '.join(update_config.feeds) or '(none)'}")
            for source in runner.sources():
                state = "on" if source.enabled else "off"
                console.print(
                    f"  [{state}] {source.name:20} {source.kind:6} {source.url}"
                )
        return

    if dry_run:
        # Show what would be updated without actually doing it
        if output_format == "json":
            import json
            sources_list = []
            if only in ("all", "sources", "emergency"):
                for source in runner.sources():
                    sources_list.append({
                        "name": source.name,
                        "kind": source.kind,
                        "url": source.url,
                        "enabled": source.enabled,
                    })
            
            feeds_list = []
            if only in ("all", "feeds", "emergency"):
                update_config = settings.update
                for feed_name in update_config.feeds:
                    if feed_name in FEEDS:
                        spec = FEEDS[feed_name]
                        feeds_list.append({
                            "name": feed_name,
                            "requires_key": spec.requires_key,
                            "description": spec.description,
                        })
                    else:
                        feeds_list.append({
                            "name": feed_name,
                            "requires_key": False,
                            "description": "Not configured",
                        })
            
            console.print(json.dumps({
                "scope": only,
                "base_rules": only in ("all", "base", "emergency"),
                "extra_sources": only in ("all", "sources", "emergency"),
                "ioc_feeds": only in ("all", "feeds", "emergency"),
                "sources": sources_list,
                "feeds": feeds_list,
            }, indent=2))
        else:
            console.print(f"[bold]Dry run:[/bold] would update '{only}'")
            base = "yes" if only in ("all", "base", "emergency") else "no"
            console.print(f"  Base rules (YARA/Sigma/Hayabusa): {base}")
            sources = "yes" if only in ("all", "sources", "emergency") else "no"
            console.print(f"  Extra sources: {sources}")
            feeds = "yes" if only in ("all", "feeds", "emergency") else "no"
            console.print(f"  IOC feeds: {feeds}")
            
            # Show source details
            if only in ("all", "sources", "emergency"):
                console.print("\n[bold]Extra sources:[/bold]")
                for source in runner.sources():
                    state = "on" if source.enabled else "off"
                    console.print(
                        f"  [{state}] {source.name:20} {source.kind:6} {source.url}"
                    )
            
            # Show feed details
            if only in ("all", "feeds", "emergency"):
                console.print("\n[bold]IOC feeds:[/bold]")
                update_config = settings.update
                for feed_name in update_config.feeds:
                    if feed_name in FEEDS:
                        spec = FEEDS[feed_name]
                        marker = "key" if spec.requires_key else "free"
                        console.print(f"  {feed_name:16} [{marker}] {spec.description}")
                    else:
                        console.print(f"  {feed_name:16} [unknown] Not configured")
            
            console.print("\n[yellow]Use without --dry-run to perform the update[/yellow]")
        return

    results = runner.run(only=only, auth_key=abusech_key)
    failures = 0
    indicators = 0
    for result in results:
        if result.ok:
            detail = f"{result.count} item(s)" if result.count else "done"
            if result.kind in ("ioc", "feed"):
                indicators += result.count
            console.print(
                f"[green]{result.name}[/green] ({result.kind}): {detail} → {result.path}"
            )
        else:
            failures += 1
            console.print(f"[yellow]skip[/yellow] {result.name}: {result.error}")

    if results:
        console.print(
            f"[bold]IOC indicators loaded:[/bold] {indicators} → "
            f"{settings.update.ioc_dir}"
        )

    # Summary of the internal rule bundle shipped in the package (not downloaded, already present).
    try:
        yara_count = sum(
            1
            for p in _INTERNAL_RULES_ROOT.rglob("*")
            if p.is_file() and p.suffix.lower() in (".yar", ".yara")
        )
        sigma_count = sum(
            1
            for p in _INTERNAL_RULES_ROOT.rglob("*")
            if p.is_file() and p.suffix.lower() in (".yml", ".yaml")
        )
        python_count = sum(
            1
            for p in _INTERNAL_RULES_ROOT.rglob("*")
            if p.is_file() and p.suffix.lower() == ".py"
        )
        console.print(
            f"[bold]Regole interne bundle[/bold] → {_INTERNAL_RULES_ROOT}"
        )
        console.print(
            f"  YARA: {yara_count}  Sigma: {sigma_count}  Python: {python_count}"
        )
    except OSError:
        pass

    if results and failures == len(results):
        console.print("[red]Nothing could be updated.[/red]")
        raise typer.Exit(code=1)


@app.command()
def update(
    config: Annotated[
        str | None, typer.Option(
            "--config",
            "-c",
            help="Config file (YAML)",
            callback=_consume_help_value,
        )
    ] = None,
    only: Annotated[
        str,
        typer.Option("--only", help="What to update: base, sources, feeds, emergency or all"),
    ] = "all",
    abusech_key: Annotated[
        str | None,
        typer.Option("--abusech-key", help="abuse.ch Auth-Key (or ABUSECH_AUTH_KEY)"),
    ] = None,
    list_sources: Annotated[
        bool, typer.Option("--list", help="Show configured sources and feeds")
    ] = False,
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Show what would be updated without doing it")
    ] = False,
    output_format: Annotated[
        str, typer.Option("--format", help="Output format for --list/--dry-run: text, json")
    ] = "text",
    # update-rules compatibility (hidden from help)
    kind: Annotated[
        str | None,
        typer.Option(
            "--kind",
            help="[DEPRECATED] Use --only base instead: yara, sigma, all",
            hidden=True,
        ),
    ] = None,
    yara_dest: Annotated[
        str | None,
        typer.Option("--yara-dest", help="[DEPRECATED] YARA destination directory", hidden=True),
    ] = None,
    sigma_dest: Annotated[
        str | None,
        typer.Option("--sigma-dest", help="[DEPRECATED] Sigma destination directory", hidden=True),
    ] = None,
    yara_url: Annotated[
        str | None,
        typer.Option("--yara-url", help="[DEPRECATED] Override YARA archive URL", hidden=True),
    ] = None,
    sigma_url: Annotated[
        str | None,
        typer.Option("--sigma-url", help="[DEPRECATED] Override Sigma archive URL", hidden=True),
    ] = None,
    # update-iocs compatibility (hidden from help)
    feed: Annotated[
        str | None,
        typer.Option(
            "--feed",
            help="[DEPRECATED] Use --only feeds instead: feed name, comma-separated, or 'all'",
            hidden=True,
        ),
    ] = None,
    dest: Annotated[
        str | None,
        typer.Option(
            "--dest",
            help="[DEPRECATED] Destination directory for normalized CSV files",
            hidden=True,
        ),
    ] = None,
    list_feeds: Annotated[
        bool,
        typer.Option(
            "--list-feeds",
            help="[DEPRECATED] List available feeds and exit",
            hidden=True,
        ),
    ] = False,
    persistent: Annotated[
        bool,
        typer.Option(
            "--persistent/--no-persistent",
            help="Install rules and IOCs into the persistent directory (~/.local/vindex) "
            "instead of the repository directories (rules/external). "
            "Enabled by default; use --no-persistent for legacy behavior.",
        ),
    ] = True,
) -> None:
    """Update base rule sets (YARA/Sigma), extra repositories and IOC feeds in one run.

    Installs into the persistent directory (~/.local/vindex) by default so a
    scan works from any directory and survives removal of the git checkout.
    Use --no-persistent for the legacy behavior (targeting the ``rules/external``
    directories of the current repository).

    Use ``--only`` to limit the scope:
    - base: official YARA and Sigma rule sets
    - sources: extra repositories (configured in update.sources)
    - feeds: public IOC feeds (configured in update.feeds)
    - emergency: sources + feeds (fast intel refresh)
    - all: everything (default)

    Use ``--list`` to show configured sources and feeds.
    Use ``--dry-run`` to preview what would be updated.
    Deprecated flags from ``update-rules`` and ``update-iocs`` are accepted for compatibility.
    """

    # Handle deprecated flags from update-rules
    if kind is not None:
        console.print("[yellow]--kind is deprecated; use --only base instead[/yellow]")
        if kind.lower() in ("yara", "sigma"):
            only = "base"  # still updates both, but user intent is base rules
    if any(v is not None for v in (yara_dest, sigma_dest, yara_url, sigma_url)):
        console.print(
            "[yellow]--yara-dest/--sigma-dest/--yara-url/--sigma-url are "
            "deprecated; use config file[/yellow]"
        )

    # Handle deprecated flags from update-iocs
    if list_feeds:
        for name, spec in FEEDS.items():
            marker = "key" if spec.requires_key else "free"
            console.print(f"[bold]{name:16}[/bold] [{marker}] {spec.description}")
        return
    if feed is not None:
        console.print("[yellow]--feed is deprecated; use --only feeds instead[/yellow]")
        only = "feeds"
    if dest is not None:
        console.print("[yellow]--dest is deprecated; use config file update.ioc_dir[/yellow]")

    if persistent:
        try:
            settings = load_config(config)
        except (OSError, ValueError, VindexError) as exc:
            console.print(f"[red]Error: {exc}[/red]")
            raise typer.Exit(code=1) from None
        results = install_persistent(settings, only=only, auth_key=abusech_key)
        console.print(f"[bold]Persistent installation[/bold] -> {persistent_root(settings)}")
        for result in results:
            if result.ok:
                console.print(
                    f"[green]OK[/green] {result.name}: {result.path} ({result.count})"
                )
            else:
                console.print(f"[red]ERR[/red] {result.name}: {result.error}")
        raise typer.Exit(code=0 if all(r.ok for r in results) else 1)

    _perform_update(config, only, abusech_key, list_sources, dry_run, output_format)

@app.command(
    help="Reinstall Vindex from its install source (PyPI, git or a local checkout)."
)
def upgrade(
    # --- Origine -----------------------------------------------------------
    source: Annotated[
        str | None,
        typer.Option(
            "--source",
            help="Install source: local path, git+URL, or pip spec. When omitted, "
            "Vindex auto-detects how it was installed (pip direct_url.json).",
            callback=_consume_help_value,
            rich_help_panel="Origine",
        ),
    ] = None,
    branch: Annotated[
        str | None,
        typer.Option(
            "--branch",
            help="Git branch to check out and pull before reinstalling (default: main).",
            callback=_consume_help_value,
            rich_help_panel="Origine",
        ),
    ] = None,
    # --- Behavior ----------------------------------------------------------
    check: Annotated[
        bool,
        typer.Option(
            "--check",
            "--dry-run",
            help="Show the exact command that would run, then exit without changing anything.",
            rich_help_panel="Behavior",
        ),
    ] = False,
    pull: Annotated[
        bool | None,
        typer.Option(
            "--pull/--no-pull",
            help="Run git pull before reinstalling (default: automatic for git checkouts).",
            rich_help_panel="Behavior",
        ),
    ] = None,
    no_deps: Annotated[
        bool,
        typer.Option(
            "--no-deps",
            help="Reinstall Vindex only, leave its dependencies untouched.",
            rich_help_panel="Behavior",
        ),
    ] = False,
    editable: Annotated[
        bool | None,
        typer.Option(
            "--editable/--no-editable",
            help="Install Vindex in editable mode (changes take effect immediately).",
            rich_help_panel="Behavior",
        ),
    ] = None,
    python: Annotated[
        str | None,
        typer.Option(
            "--python",
            help="Interpreter to install into (e.g. .venv/bin/python); default: the current one.",
            callback=_consume_help_value,
            rich_help_panel="Behavior",
        ),
    ] = None,
    break_system: Annotated[
        bool,
        typer.Option(
            "--break-system-packages",
            help="Allow pip to modify an externally-managed Python (PEP 668).",
            rich_help_panel="Behavior",
        ),
    ] = False,
    no_venv: Annotated[
        bool,
        typer.Option(
            "--no-venv",
            help="Do not auto-detect and use a project .venv when run outside one.",
            rich_help_panel="Behavior",
        ),
    ] = False,
    yes: Annotated[
        bool, typer.Option("--yes", "-y", help="Do not ask for confirmation before reinstalling")
    ] = False,
) -> None:
    """Reinstall Vindex from its install source (PyPI, git or a local checkout).

    Detects how Vindex was installed (pip's ``direct_url.json``), can
    ``git pull`` a local checkout first (on ``main`` unless ``--branch`` is
    given), then reruns ``pip install``. Use ``--check`` to see the exact
    command without running it.

    Examples:

      vindex upgrade --check
      vindex upgrade --source git+https://github.com/crazyworlds/vindex.git --branch main
      vindex upgrade --python .venv/bin/python --yes
    """

    from vindex.upgrade import (
        _externally_managed,
        _in_venv,
        find_venv_python,
        plan_upgrade,
        run_upgrade,
        venv_project,
    )

    python_to_use = python
    if python_to_use is None and not no_venv and not _in_venv():
        detected = find_venv_python()
        if not detected:
            # Editable installs keep their venv next to the project source,
            # so also look in the directory where the vindex package itself
            # lives (cwd may be an unrelated checkout).
            try:
                import vindex as _vindex_pkg

                _vindex_dir = Path(_vindex_pkg.__file__).resolve().parent.parent
                detected = find_venv_python(_vindex_dir)
            except Exception:  # noqa: BLE001 - best effort
                pass
        if not detected and _externally_managed():
            # No venv found and system Python is externally managed (PEP 668):
            # create a project venv under the persistent install dir so the
            # upgrade can proceed without --break-system-packages.
            try:
                import vindex as _vindex_pkg

                _vindex_dir = Path(_vindex_pkg.__file__).resolve().parent.parent
                detected = find_venv_python(_vindex_dir) or str(
                    Path.home() / ".local" / "vindex" / ".venv" / "bin" / "python"
                )
                _venv_dir = Path(detected).resolve().parent.parent
                if not _venv_dir.exists():
                    console.print(
                        f"Creating project venv at [dim]{_venv_dir}[/] ..."
                    )
                    subprocess.run(
                        [sys.executable, "-m", "venv", str(_venv_dir)], check=True
                    )
                console.print(f"Using project venv: [dim]{detected}[/]")
            except Exception as exc:  # noqa: BLE001
                console.print(f"[red]Cannot auto-create venv: {exc}[/red]")
        if detected:
            python_to_use = detected
            if source is None:
                project = venv_project(detected)
                if project is not None:
                    source = str(project)

    plan = plan_upgrade(
        source,
        no_deps=no_deps,
        editable=editable,
        pull=pull,
        python=python_to_use,
        break_system=break_system,
        branch=branch,
    )
    console.print(f"[bold]Vindex[/] current version: [cyan]{plan.version}[/]")
    console.print(f"Install source: {plan.describe()}")
    console.print(f"Interpreter: [dim]{plan.interpreter}[/]")
    if plan.pull and plan.source:
        if plan.branch:
            console.print(
                f"git checkout: [dim]git -C {plan.source} checkout {plan.branch}[/]"
            )
        console.print(f"git pull: [dim]git -C {plan.source} pull --ff-only[/]")
    console.print(f"Command: [dim]{' '.join(plan.pip_args)}[/]")
    if plan.blocked_reason:
        style = "yellow" if check else "red"
        console.print(f"[{style}]{plan.blocked_reason}[/{style}]")
        if not check:
            raise typer.Exit(1)
    if check:
        return
    if not yes and console.is_terminal:
        typer.confirm("Proceed with reinstall?", abort=True)
    code = run_upgrade(plan)
    if code != 0:
        raise typer.Exit(code)
    console.print(
        "[green]Upgrade complete.[/] Restart the shell if the `vindex` "
        "script was in use."
    )

@app.command()
def version() -> None:
    """Show the Vindex version."""

    console.print(f"[bold #F59E0B]Vindex[/] [dim]v{display_version()}[/]")


report_app = typer.Typer(
    help=(
        "Generate post-scan reports and exports from the unified output DB "
        "(html, csv, json, timeline, plaso, ioc)."
    )
)
app.add_typer(report_app, name="report")


def _load_scan_findings(
    scan_id: str,
    db_path: str,
    severity: str | None = None,
    rule_id: str | None = None,
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, Any]]:
    """Load a scan row, findings and stats from the unified output DB."""

    db = SQLiteOutputDB(db_path)
    try:
        scan = db.get_scan(scan_id)
        findings = db.get_findings_by_scan(scan_id, severity=severity, rule_id=rule_id)
        stats = db.get_scan_stats(scan_id)
    finally:
        db.close()
    return scan, findings, stats


def _load_scan_results(scan_id: str, db_path: str) -> list[dict[str, Any]]:
    """Load persisted coverage/performance telemetry rows from the output DB."""

    db = SQLiteOutputDB(db_path)
    try:
        return db.get_scan_results(scan_id)
    finally:
        db.close()


@report_app.command("html")
def report_html(
    scan_id: Annotated[str, typer.Argument(
        help="Scan id to render",
        callback=_consume_help_value,
    )],
    output: Annotated[str | None, typer.Option(
        "--output",
        "-o",
        help="Output HTML path (default: report_<scan_id>.html)",
        callback=_consume_help_value,
    )] = None,
    db_path: Annotated[
        str, typer.Option(
            "--db-path",
            help="Unified output database path",
            callback=_consume_help_value,
        )
    ] = DEFAULT_DB_PATH,
    severity: Annotated[str | None, typer.Option(
        "--severity",
        help="Only include findings with this severity",
        callback=_consume_help_value,
    )] = None,
    rule_id: Annotated[str | None, typer.Option(
        "--rule-id",
        help="Only include findings for this rule id",
        callback=_consume_help_value,
    )] = None,
    title: Annotated[str | None, typer.Option(
        "--title",
        help="Report title",
        callback=_consume_help_value,
    )] = None,
    max_findings: Annotated[int | None, typer.Option(
        "--max-findings",
        help="Cap rendered findings (most severe first); 0 = unlimited",
        callback=_consume_help_value,
    )] = None,
) -> None:
    """Render a self-contained filterable HTML report from the output DB."""

    from vindex.output.html_report import generate_html_report

    scan, findings, _stats = _load_scan_findings(
        scan_id, db_path, severity=severity, rule_id=rule_id
    )
    scan_results = _load_scan_results(scan_id, db_path)
    target = (scan or {}).get("target") or ""
    out_path = (
        Path(output).expanduser()
        if output
        else Path(f"report_{scan_id}.html")
    )
    written = generate_html_report(
        findings,
        scan_id,
        target,
        out_path,
        title=title,
        max_findings=max_findings,
        scan_results=scan_results,
    )
    console.print(
        f"[green]HTML report[/green] {len(findings)} finding(s) -> {written}"
    )


@report_app.command("csv")
def report_csv(
    scan_id: Annotated[str, typer.Argument(
        help="Scan id whose findings to export",
        callback=_consume_help_value,
    )],
    output: Annotated[str | None, typer.Option(
        "--output",
        "-o",
        help="Output CSV path (default: stdout)",
        callback=_consume_help_value,
    )] = None,
    db_path: Annotated[
        str, typer.Option(
            "--db-path",
            help="Unified output database path",
            callback=_consume_help_value,
        )
    ] = DEFAULT_DB_PATH,
    severity: Annotated[str | None, typer.Option(
        "--severity",
        help="Only include findings with this severity",
        callback=_consume_help_value,
    )] = None,
    rule_id: Annotated[str | None, typer.Option(
        "--rule-id",
        help="Only include findings for this rule id",
        callback=_consume_help_value,
    )] = None,
) -> None:
    """Export a scan's findings as CSV from the output DB."""

    from vindex.output.report import render_findings_csv

    _scan, findings, _stats = _load_scan_findings(
        scan_id, db_path, severity=severity, rule_id=rule_id
    )
    text = render_findings_csv(findings)
    if output:
        out_path = Path(output).expanduser()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text, encoding="utf-8")
        console.print(
            f"[green]CSV report[/green] {len(findings)} finding(s) -> {out_path}"
        )
    else:
        sys.stdout.write(text)


@report_app.command("json")
def report_json(
    scan_id: Annotated[str, typer.Argument(
        help="Scan id whose findings to export",
        callback=_consume_help_value,
    )],
    output: Annotated[str | None, typer.Option(
        "--output",
        "-o",
        help="Output JSON path (default: stdout)",
        callback=_consume_help_value,
    )] = None,
    db_path: Annotated[
        str, typer.Option(
            "--db-path",
            help="Unified output database path",
            callback=_consume_help_value,
        )
    ] = DEFAULT_DB_PATH,
    severity: Annotated[str | None, typer.Option(
        "--severity",
        help="Only include findings with this severity",
        callback=_consume_help_value,
    )] = None,
    rule_id: Annotated[str | None, typer.Option(
        "--rule-id",
        help="Only include findings for this rule id",
        callback=_consume_help_value,
    )] = None,
) -> None:
    """Export a scan's findings as a structured JSON report from the output DB."""

    from vindex.output.report import render_findings_json

    scan, findings, stats = _load_scan_findings(
        scan_id, db_path, severity=severity, rule_id=rule_id
    )
    text = render_findings_json(findings, scan=scan, stats=stats)
    if output:
        out_path = Path(output).expanduser()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text + "\n", encoding="utf-8")
        console.print(
            f"[green]JSON report[/green] {len(findings)} finding(s) -> {out_path}"
        )
    else:
        sys.stdout.write(text + "\n")


@report_app.command("timeline")
def report_timeline(
    scan_id: Annotated[str, typer.Argument(
        help="Scan id whose timeline events to export",
        callback=_consume_help_value,
    )],
    output: Annotated[str | None, typer.Option(
        "--output",
        "-o",
        help="Output timeline CSV path (default: stdout)",
        callback=_consume_help_value,
    )] = None,
    db_path: Annotated[
        str, typer.Option(
            "--db-path",
            help="Unified output database path",
            callback=_consume_help_value,
        )
    ] = DEFAULT_DB_PATH,
    scope: Annotated[
        str, typer.Option(
            "--scope",
            help="Export scope: all or matches (only rows with a finding)",
            callback=_consume_help_value,
        )
    ] = "all",
) -> None:
    """Export a scan's timeline events as a Timesketch-compatible CSV.

    Reads ``timeline_events`` from the unified output database. ``--scope
    matches`` keeps only rows carrying a sigma/ioc/yara finding, mirroring
    :class:`vindex.config.TimelineConfig`.
    """

    import csv

    from vindex.core.timeline import TIMELINE_COLUMNS, has_finding

    if scope not in ("all", "matches"):
        console.print("[red]--scope must be 'all' or 'matches'[/red]")
        raise typer.Exit(code=2)

    db = SQLiteOutputDB(db_path)
    try:
        rows = db.get_timeline_by_scan(scan_id)
    finally:
        db.close()

    if not rows:
        console.print("[yellow]No timeline events found[/yellow]")
        return

    def _iter():
        for row in rows:
            values = [row.get(name, "") for name in TIMELINE_COLUMNS]
            if scope == "matches" and not has_finding(values):
                continue
            yield {name: row.get(name, "") for name in TIMELINE_COLUMNS}

    if output:
        out_path = Path(output).expanduser()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with out_path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=TIMELINE_COLUMNS)
            writer.writeheader()
            count = 0
            for row in _iter():
                writer.writerow(row)
                count += 1
        console.print(f"[green]Timeline export[/green] {count} event(s) -> {out_path}")
    else:
        writer = csv.DictWriter(sys.stdout, fieldnames=TIMELINE_COLUMNS)
        writer.writeheader()
        count = 0
        for row in _iter():
            writer.writerow(row)
            count += 1
        console.print(
            f"[green]Timeline export[/green] {count} event(s) -> stdout",
            file=sys.stderr,
        )


@report_app.command("plaso")
def report_plaso(
    scan_id: Annotated[str, typer.Argument(
        help="Scan id whose timeline events to export",
        callback=_consume_help_value,
    )],
    output: Annotated[str | None, typer.Option(
        "--output",
        "-o",
        help="Output plaso L2T CSV path",
        callback=_consume_help_value,
    )] = None,
    db_path: Annotated[
        str, typer.Option(
            "--db-path",
            help="Unified output database path",
            callback=_consume_help_value,
        )
    ] = DEFAULT_DB_PATH,
    scope: Annotated[
        str, typer.Option(
            "--scope",
            help="Export scope: all or matches (only rows with a finding)",
            callback=_consume_help_value,
        )
    ] = "all",
) -> None:
    """Export a scan's timeline events as a plaso log2timeline (L2T) CSV.

    Reads ``timeline_events`` from the unified output database and reuses
    :mod:`vindex.output.plaso`. ``--scope matches`` keeps only rows carrying a
    sigma/ioc/yara finding, mirroring :class:`vindex.config.PlasoConfig`.
    """

    from vindex.core.timeline import TIMELINE_COLUMNS, has_finding
    from vindex.output.plaso import write_plaso_csv_from_rows

    if scope not in ("all", "matches"):
        console.print("[red]--scope must be 'all' or 'matches'[/red]")
        raise typer.Exit(code=2)

    if output is None:
        console.print("[red]--output is required for plaso export[/red]")
        raise typer.Exit(code=1)

    db = SQLiteOutputDB(db_path)
    try:
        rows = db.get_timeline_by_scan(scan_id)
    finally:
        db.close()

    if not rows:
        console.print("[yellow]No timeline events found[/yellow]")
        return

    def _iter():
        for row in rows:
            values = [row.get(name, "") for name in TIMELINE_COLUMNS]
            if scope == "matches" and not has_finding(values):
                continue
            yield {name: row.get(name, "") for name in TIMELINE_COLUMNS}

    count = write_plaso_csv_from_rows(
        _iter(), Path(output).expanduser(), only_findings=(scope == "matches")
    )
    console.print(f"[green]Plaso export[/green] {count} event(s) -> {output}")


@report_app.command("ioc")
def report_ioc(
    scan_id: Annotated[str, typer.Argument(
        help="Scan id whose findings to extract IOCs from",
        callback=_consume_help_value,
    )],
    output: Annotated[str | None, typer.Option(
        "--output",
        "-o",
        help="Output IOC feed path",
        callback=_consume_help_value,
    )] = None,
    output_format: Annotated[
        str, typer.Option(
            "--format",
            help="Export format: csv, stix2, firewall",
            callback=_consume_help_value,
        )
    ] = "csv",
    db_path: Annotated[
        str, typer.Option(
            "--db-path",
            help="Unified output database path",
            callback=_consume_help_value,
        )
    ] = DEFAULT_DB_PATH,
) -> None:
    """Export containment IOCs (attacker IPs, webshell hashes, C2 domains).

    Findings are read from the unified output database for ``scan_id``.
    """

    if output is None:
        console.print("[red]--output is required[/red]")
        raise typer.Exit(code=1)

    from vindex.output.report import normalize_finding

    _scan, findings, _stats = _load_scan_findings(scan_id, db_path)
    entries = extract_iocs_from_findings([normalize_finding(f) for f in findings])
    destination = write_export(entries, Path(output).expanduser(), output_format)
    console.print(f"[green]IOC export[/green] {len(entries)} indicator(s) -> {destination}")


scan_app = typer.Typer(
    help="Manage scans recorded in the unified output database (list, show, rm, diff)."
)
app.add_typer(scan_app, name="scans")


@scan_app.command("list")
def scans_list(
    scan_id: Annotated[str | None, typer.Option(
        "--scan-id",
        help="Filter by scan id",
        callback=_consume_help_value,
    )] = None,
    db_path: Annotated[
        str, typer.Option(
            "--db-path",
            help="Unified output database path",
            callback=_consume_help_value,
        )
    ] = DEFAULT_DB_PATH,
    output_format: Annotated[
        str, typer.Option(
            "--format",
            help="Output format: text, json",
            callback=_consume_help_value,
        )
    ] = "text",
) -> None:
    """List scans recorded in the unified output database."""

    db = SQLiteOutputDB(db_path)
    try:
        rows = db.list_scans()
        if scan_id:
            rows = [r for r in rows if r["id"] == scan_id]
        if not rows:
            if output_format == "json":
                console.print("[]")
            else:
                console.print("[yellow]No scans found[/yellow]")
            return
        if output_format == "json":
            console.print(json.dumps(rows, indent=2, default=str))
        else:
            for row in rows:
                console.print(
                    f"{row['id']}  {row['started_at']}  {row['status']}  "
                    f"{row['target_type']}:{row['target']}  "
                    f"files={row['total_files']} matches={row['total_matches']}"
                )
    finally:
        db.close()


@scan_app.command("show")
def scans_show(
    scan_id: Annotated[str, typer.Argument(
        help="Scan id to show",
        callback=_consume_help_value,
    )],
    db_path: Annotated[
        str, typer.Option(
            "--db-path",
            help="Unified output database path",
            callback=_consume_help_value,
        )
    ] = DEFAULT_DB_PATH,
) -> None:
    """Show a scan's details and aggregate statistics."""

    db = SQLiteOutputDB(db_path)
    try:
        scan = db.get_scan(scan_id)
        if scan is None:
            console.print(f"[red]Scan not found: {scan_id}[/red]")
            raise typer.Exit(code=1)
        stats = db.get_scan_stats(scan_id)
        iocs = db.get_iocs_by_scan(scan_id)
        checkpoints = db.list_checkpoints(scan_id)
        console.print(f"[bold]Scan[/bold] {scan['id']}")
        console.print(f"  target: {scan['target_type']}:{scan['target']}")
        console.print(f"  status: {scan['status']}")
        console.print(f"  app version: {scan.get('app_version') or '-'}")
        console.print(f"  engine version: {scan.get('engine_version') or '-'}")
        console.print(f"  rules version: {scan.get('rules_version') or '-'}")
        console.print(f"  started: {scan['started_at']}")
        console.print(f"  finished: {scan['finished_at'] or '-'}")
        console.print(f"  files scanned: {scan['total_files']}")
        console.print(f"  total matches: {scan['total_matches']}")
        console.print(f"  by severity: {stats['by_severity'] or {}}")
        console.print(f"  iocs: {len(iocs)}")
        console.print(f"  checkpoints: {len(checkpoints)}")
        if scan["error_message"]:
            console.print(f"  [red]error:[/red] {scan['error_message']}")
    finally:
        db.close()


@scan_app.command("rm")
def scans_rm(
    scan_id: Annotated[str, typer.Argument(
        help="Scan id to delete (cascade)",
        callback=_consume_help_value,
    )],
    db_path: Annotated[
        str, typer.Option(
            "--db-path",
            help="Unified output database path",
            callback=_consume_help_value,
        )
    ] = DEFAULT_DB_PATH,
    yes: Annotated[
        bool, typer.Option(
            "--yes",
            help="Skip confirmation prompt",
            callback=_consume_help_value,
        )
    ] = False,
) -> None:
    """Delete a scan and every dependent row (findings, IOCs, timeline, checkpoints, artifacts)."""

    if not yes and _interactive_terminal() and not typer.confirm(
        f"Delete scan {scan_id} and all dependent rows?", default=False
    ):
        console.print("[yellow]Aborted[/yellow]")
        return
    db = SQLiteOutputDB(db_path)
    try:
        removed = db.delete_scan(scan_id)
        if removed:
            console.print(
                f"[green]Deleted scan {scan_id} and all dependent rows[/green]"
            )
        else:
            console.print(f"[yellow]Scan not found: {scan_id}[/yellow]")
    finally:
        db.close()


@scan_app.command("diff")
def scans_diff(
    id_a: Annotated[str, typer.Argument(help="First scan id", callback=_consume_help_value)],
    id_b: Annotated[str, typer.Argument(help="Second scan id", callback=_consume_help_value)],
    db_path: Annotated[
        str, typer.Option(
            "--db-path",
            help="Unified output database path",
            callback=_consume_help_value,
        )
    ] = DEFAULT_DB_PATH,
) -> None:
    """Compare the findings of two scans."""

    db = SQLiteOutputDB(db_path)
    try:
        findings_a = db.get_findings_by_scan(id_a)
        findings_b = db.get_findings_by_scan(id_b)

        def key(f: dict[str, Any]) -> tuple[str, ...]:
            return (
                f["rule_id"],
                f["rule_name"],
                str(f["row_pk"]) if f["row_pk"] is not None else "",
                f["table_name"],
            )

        keys_a = {key(f) for f in findings_a}
        keys_b = {key(f) for f in findings_b}
        only_a = [f for f in findings_a if key(f) not in keys_b]
        only_b = [f for f in findings_b if key(f) not in keys_a]

        console.print(f"[bold]Diff[/bold] {id_a} vs {id_b}")
        console.print(f"  findings in {id_a}: {len(findings_a)}")
        console.print(f"  findings in {id_b}: {len(findings_b)}")
        console.print(f"  common: {len(keys_a & keys_b)}")
        console.print(f"  only in {id_a}: {len(only_a)}")
        console.print(f"  only in {id_b}: {len(only_b)}")
        for f in only_a[:25]:
            console.print(
                f"  -{id_a} {f['rule_id']} {f['rule_name']} "
                f"{f['table_name']} pk={f['row_pk']} sev={f['severity']}"
            )
        for f in only_b[:25]:
            console.print(
                f"  +{id_b} {f['rule_id']} {f['rule_name']} "
                f"{f['table_name']} pk={f['row_pk']} sev={f['severity']}"
            )
    finally:
        db.close()


checkpoint_app = typer.Typer(help="Manage scan checkpoints.")
app.add_typer(checkpoint_app, name="checkpoint")


@checkpoint_app.command("list")
def checkpoint_list(
    scan_id: Annotated[str | None, typer.Option(
        "--scan-id",
        help="Filter by scan id",
        callback=_consume_help_value,
    )] = None,
    db_path: Annotated[
        str, typer.Option(
            "--db-path",
            help="Unified output database path",
            callback=_consume_help_value,
        )
    ] = DEFAULT_DB_PATH,
    output_format: Annotated[
        str, typer.Option(
            "--format",
            help="Output format: text, json",
            callback=_consume_help_value,
        )
    ] = "text",
) -> None:
    """List checkpoints recorded in the unified output database."""

    db = SQLiteOutputDB(db_path)
    try:
        rows = db.list_checkpoints(scan_id)
        if not rows:
            if output_format == "json":
                console.print("[]")
            else:
                console.print("[yellow]No checkpoints found[/yellow]")
            return
        if output_format == "json":
            console.print(json.dumps(rows, indent=2, default=str))
        else:
            for row in rows:
                console.print(
                    f"{row['scan_id']}  {row['table_name']}  "
                    f"offset={row['last_offset']}  rows={row['rows_processed']}  "
                    f"updated={row['updated_at']}"
                )
    finally:
        db.close()


@checkpoint_app.command("rm")
def checkpoint_rm(
    scan_id: Annotated[str, typer.Argument(
        help="Scan id whose checkpoints to delete",
        callback=_consume_help_value,
    )],
    db_path: Annotated[
        str, typer.Option(
            "--db-path",
            help="Unified output database path",
            callback=_consume_help_value,
        )
    ] = DEFAULT_DB_PATH,
) -> None:
    """Delete only the checkpoint rows for a scan (findings/IOCs are kept)."""

    db = SQLiteOutputDB(db_path)
    try:
        removed = db.delete_checkpoints(scan_id)
        console.print(f"[green]Deleted {removed} checkpoint row(s) for {scan_id}[/green]")
    finally:
        db.close()


clean_app = typer.Typer(
    help="Eradication and recovery: quarantine, delete, or restore matched items."
)
app.add_typer(clean_app, name="clean", hidden=True)


@clean_app.command("list")
def clean_list(
    config: Annotated[str | None, typer.Option(
        "--config",
        "-c",
        help="Config file (YAML)",
        callback=_consume_help_value,
    )] = None,
    scan_id: Annotated[
        str | None, typer.Option(
            "--scan-id",
            help="Filter by scan ID",
            callback=_consume_help_value,
        )
    ] = None,
    output_format: Annotated[
        str, typer.Option(
            "--format",
            help="Output format: text, json",
            callback=_consume_help_value,
        )
    ] = "text",
) -> None:
    """List quarantined items."""

    async def _list() -> None:
        settings = load_config(config)
        cleaner = Cleaner(settings)
        items = cleaner.list_quarantine(scan_id)
        if not items:
            if output_format == "json":
                console.print("[]")
            else:
                console.print("[yellow]No quarantined items found[/yellow]")
            return

        if output_format == "json":
            import json
            console.print(json.dumps(items, indent=2, default=str))
        else:
            console.print(f"\n[bold]Quarantined items ({len(items)})[/bold]:")
            for item in items:
                restored = " (restored)" if item["restored_at"] else ""
                console.print(
                    f"  {item['quarantined_at']}  {item['original_path']}  "
                    f"rule={item['match_rule_id']}  severity={item['match_severity']}{restored}"
                )

    _run_async(_list())


@clean_app.command("cleanup")
def clean_cleanup(
    config: Annotated[str | None, typer.Option(
        "--config",
        "-c",
        help="Config file (YAML)",
        callback=_consume_help_value,
    )] = None,
    retention_days: Annotated[
        int | None, typer.Option("--retention-days", help="Days to retain quarantine")
    ] = None,
) -> None:
    """Remove old quarantine entries."""

    async def _cleanup() -> None:
        settings = load_config(config)
        cleaner = Cleaner(settings)
        removed = cleaner.cleanup_quarantine(retention_days)
        console.print(f"[green]Removed {removed} old quarantine entries[/green]")

    _run_async(_cleanup())


@clean_app.command("run")
def clean_run(
    config: Annotated[str | None, typer.Option(
        "--config",
        "-c",
        help="Config file (YAML)",
        callback=_consume_help_value,
    )] = None,
    results: Annotated[
        str | None,
        typer.Option(
            "--results",
            "-r",
            help="Path to scan results JSONL file",
            callback=_consume_help_value,
        ),
    ] = None,
    scan_id: Annotated[
        str | None, typer.Option(
            "--scan-id",
            help="Scan ID to clean (uses latest results)",
            callback=_consume_help_value,
        )
    ] = None,
    action: Annotated[
        str,
        typer.Option(
            "--action",
            "-a",
            help="Default action for matches: quarantine, delete, restore, ignore",
            callback=_consume_help_value,
        ),
    ] = "quarantine",
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Show plan without executing")
    ] = False,
    auto_yes: Annotated[
        bool, typer.Option("--yes", "-y", help="Auto-confirm without prompting")
    ] = False,
    skip_backup: Annotated[
        bool, typer.Option("--skip-backup", help="Skip DFIR backup (not recommended)")
    ] = False,
    output_format: Annotated[
        str, typer.Option(
            "--format",
            help="Output format: text, json",
            callback=_consume_help_value,
        )
    ] = "text",
) -> None:
    """Build and execute a cleanup plan from scan results."""

    async def _run() -> None:
        settings = load_config(config)

        # Override clean settings from CLI
        if action:
            settings.clean.default_action = action
        if dry_run:
            settings.clean.dry_run = True
        if skip_backup:
            settings.clean.skip_backup = True

        cleaner = Cleaner(settings)

        # Need scan results to build plan
        if not results and not scan_id:
            console.print("[red]Either --results or --scan-id is required[/red]")
            raise typer.Exit(code=2)

        # Load scan results
        scan_results: list[ScanResult] = []
        if results:
            import json
            from datetime import UTC, datetime

            with open(results, encoding="utf-8") as f:
                for line in f:
                    data = json.loads(line)
                    match = RuleMatch(
                        rule_id=data["rule_id"],
                        rule_type=data["rule_type"],
                        rule_name=data["rule_name"],
                        severity=data["severity"],
                        tags=data.get("tags", []),
                        meta=data.get("meta", {}),
                        matched_data=data.get("matched_data", {}),
                        row_pk=data.get("row_pk"),
                        row_index=data.get("row_index"),
                        table=data.get("table", ""),
                        timestamp=datetime.fromisoformat(data["timestamp"].replace("Z", "+00:00"))
                        if data.get("timestamp")
                        else datetime.now(UTC),
                    )
                    schema = match.meta.get("schema")
                    existing = next(
                        (r for r in scan_results if r.table == match.table and r.schema == schema),
                        None,
                    )
                    if existing is None:
                        existing = ScanResult(table=match.table, schema=schema, rows_scanned=0)
                        scan_results.append(existing)
                    existing.matches.append(match)

        if not scan_results:
            console.print("[yellow]No matches found in results[/yellow]")
            return

        # Build and execute plan
        plan = cleaner.create_plan(scan_results, scan_id or f"clean_{int(time.time())}")
        if not plan.actions:
            console.print("[yellow]No actions planned[/yellow]")
            return

        # Connect to database if any DB actions are planned
        has_db_actions = any(a.target_type == "db_row" for a in plan.actions)
        if has_db_actions:
            await cleaner.connect_db()

        try:
            executed_plan = await cleaner.execute_plan(
                plan, confirm=not auto_yes, auto_confirm=auto_yes
            )
        finally:
            await cleaner.close_db()

        # Summary
        done = sum(1 for a in executed_plan.actions if a.status == "done")
        failed = sum(1 for a in executed_plan.actions if a.status == "failed")
        skipped = sum(1 for a in executed_plan.actions if a.status == "skipped")

        if output_format == "json":
            import json
            console.print(json.dumps({
                "summary": {
                    "done": done,
                    "failed": failed,
                    "skipped": skipped,
                    "total": len(executed_plan.actions)
                },
                "actions": [
                    {
                        "description": a.description,
                        "target_type": a.target_type,
                        "action": a.action,
                        "status": a.status,
                        "error": a.error
                    }
                    for a in executed_plan.actions
                ]
            }, indent=2))
        else:
            console.print(
                f"\n[bold]Cleanup complete[/bold]: {done} done, "
                f"{failed} failed, {skipped} skipped"
            )
            if failed:
                for a in executed_plan.actions:
                    if a.status == "failed":
                        console.print(f"  [red]FAILED[/red] {a.description}: {a.error}")

    _run_async(_run())


if __name__ == "__main__":
    app()
