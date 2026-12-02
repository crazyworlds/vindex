"""Typer CLI entrypoint for Vindex."""

from __future__ import annotations

import asyncio
import difflib
import os
import re
import time
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from vindex import __version__
from vindex.branding import print_banner
from vindex.checkpoint.store import CheckpointStore
from vindex.config import OutputHandlerConfig, load_config
from vindex.core.cleaner import Cleaner
from vindex.core.scanner import Scanner
from vindex.db.factory import create_database
from vindex.exceptions import VindexError
from vindex.ioc.feeds import FEEDS, KEYLESS_FEEDS, update_feed
from vindex.models import RuleMatch, ScanResult
from vindex.rules.dsl_engine import DslEngine
from vindex.rules.python_engine import PythonEngine
from vindex.rules.sigma_engine import SigmaEngine
from vindex.rules.updater import RuleUpdater
from vindex.rules.yara_engine import DEFAULT_EXTERNALS, YaraEngine
from vindex.scenarios import ScenarioLoader, validate_query
from vindex.updater import UpdateRunner

app = typer.Typer(
    name="vindex",
    help="Vindex — Database scanner with Sigma, YARA, and IOC support.",
    no_args_is_help=True,
)
console = Console()


@app.callback()
def _main(
    no_banner: Annotated[
        bool, typer.Option("--no-banner", help="Suppress the startup banner")
    ] = False,
) -> None:
    """Vindex — Database, Files and Logs DFIR Scanner."""

    if not no_banner:
        print_banner(console, __version__, compact=not console.is_terminal)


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


@app.command()
def version() -> None:
    """Show the Vindex version."""

    console.print(f"[bold #F59E0B]Vindex[/] [dim]v{__version__}[/]")


@app.command()
def scan(
    config: Annotated[str | None, typer.Option("--config", "-c", help="Config file (YAML)")] = None,
    modules: Annotated[
        str | None,
        typer.Option("--modules", help="Comma-separated modules: sql, files, logs"),
    ] = None,
    files: Annotated[
        list[str] | None,
        typer.Option("--files", help="File or directory to scan (repeatable)"),
    ] = None,
    logs: Annotated[
        list[str] | None,
        typer.Option("--logs", help="Log file, directory or glob (repeatable)"),
    ] = None,
    db_uri: Annotated[str | None, typer.Option("--db-uri", help="Override database URI")] = None,
    tables: Annotated[str | None, typer.Option("--tables", help="Comma-separated tables")] = None,
    exclude_tables: Annotated[
        str | None, typer.Option("--exclude-tables", help="Comma-separated table patterns to skip")
    ] = None,
    batch_size: Annotated[
        int | None, typer.Option("--batch-size", help="Rows per batch (default: from config)")
    ] = None,
    workers: Annotated[
        int | None, typer.Option("--workers", help="Parallel table workers (default: from config)")
    ] = None,
    resume: Annotated[
        bool | None,
        typer.Option("--resume/--no-resume", help="Resume from the last checkpoint"),
    ] = None,
    output: Annotated[
        list[str] | None, typer.Option("--output", help="Output handler: type[:path]")
    ] = None,
    no_cache: Annotated[
        bool, typer.Option("--no-cache", help="Ignore the compiled-rule cache")
    ] = False,
    ai_report: Annotated[
        bool | None,
        typer.Option(
            "--ai-report/--no-ai-report",
            help="Enable/disable pseudonymized AI report (dual .ai.* output)",
        ),
    ] = None,
    ai_suffix: Annotated[
        str | None, typer.Option("--ai-suffix", help="Suffix for AI-targeted files (default: .ai)")
    ] = None,
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Show the plan without scanning")
    ] = False,
) -> None:
    """Scan database contents against the configured rules and IOCs."""

    async def _scan() -> None:
        settings = load_config(config)
        if ai_report is not None:
            settings.pseudonymization.enabled = ai_report
        if ai_suffix:
            settings.pseudonymization.ai_suffix = ai_suffix
        if modules:
            settings.scan.modules = [
                module.strip() for module in modules.split(",") if module.strip()
            ]
        if files:
            settings.files.paths.extend(files)
            if "files" not in settings.scan.modules:
                settings.scan.modules.append("files")
        if logs:
            settings.logs.paths.extend(logs)
            if "logs" not in settings.scan.modules:
                settings.scan.modules.append("logs")
        if db_uri:
            settings.database.uri = db_uri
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

        if output:
            handlers = []
            for spec in output:
                handler_type, _, handler_path = spec.partition(":")
                handlers.append(
                    OutputHandlerConfig(type=handler_type, path=handler_path or None)
                )
            settings.output.handlers = handlers

        scanner = Scanner(settings, use_cache=not no_cache)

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
            await scanner.close()
            return

        results = await scanner.scan()

        total_matches = sum(len(r.matches) for r in results)
        total_rows = sum(r.rows_scanned for r in results)
        console.print(
            f"\n[bold green]Scan complete[/bold green]: "
            f"{total_rows} item(s) scanned, {total_matches} matches"
        )
        for result in results:
            prefix = f"{result.schema}." if result.schema else ""
            if result.errors:
                console.print(f"[red]{prefix}{result.table}: {len(result.errors)} error(s)[/red]")
                for error in result.errors:
                    console.print(f"  - {error}")
            else:
                console.print(
                    f"  {prefix}{result.table}: {result.rows_scanned} rows, "
                    f"{len(result.matches)} matches"
                )

    _run_async(_scan())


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


@app.command()
def ai_decode(
    mapping: Annotated[str, typer.Option("--mapping", help="SQLite mapping DB")],
    input: Annotated[str, typer.Option("--input", help="LLM response file (JSON/JSONL/text)")],
    output: Annotated[
        str | None, typer.Option("--output", help="Decoded output path (default: stdout)")
    ] = None,
    fuzzy: Annotated[
        bool, typer.Option("--fuzzy/--no-fuzzy", help="Tolerate LLM-mutated tokens")
    ] = True,
) -> None:
    """Restore original values in an AI response using a scan's mapping DB."""

    from vindex.pseudo import MappingStore

    mapping_path = Path(mapping).expanduser()
    if not mapping_path.exists():
        console.print(f"[red]Mapping DB not found: {mapping_path}[/red]")
        raise typer.Exit(code=1)

    store = MappingStore.from_path(mapping_path)
    try:
        pairs = store.pairs()
        text = Path(input).expanduser().read_text(encoding="utf-8")
        decoded = _decode_exact(text, pairs)
        if fuzzy:
            decoded = _decode_fuzzy(decoded, pairs)
    finally:
        store.close()

    if output:
        Path(output).expanduser().write_text(decoded, encoding="utf-8")
        console.print(
            f"[green]Decoded[/green] {len(pairs)} mapping(s) -> {output}"
        )
    else:
        console.print(decoded)


@app.command()
def init_config(
    out: Annotated[str, typer.Option("--out", "-o", help="Output config path")] = "config.yaml",
) -> None:
    """Generate a starter configuration file."""

    source = Path("config.example.yaml")
    if not source.exists():
        console.print("[red]config.example.yaml not found[/red]")
        raise typer.Exit(code=1)
    Path(out).write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
    console.print(f"[green]Config written to {out}[/green]")


@app.command()
def test_rules(
    rules_dir: Annotated[
        str, typer.Option("--rules-dir", help="Rules directory to validate")
    ] = "intel",
) -> None:
    """Validate rule syntax without scanning."""

    async def _test() -> None:
        base = Path(rules_dir).expanduser()
        if not base.exists():
            console.print(f"[yellow]Rules directory {base} does not exist[/yellow]")
            return

        errors = 0
        checked = 0

        def check(kind: str, path: Path, loader) -> None:
            nonlocal errors, checked
            checked += 1
            try:
                loader(path)
                console.print(f"[green]OK[/green]   {kind:<6} {path}")
            except Exception as exc:  # rule errors are user-facing
                errors += 1
                console.print(f"[red]FAIL[/red] {kind:<6} {path} — {exc}")

        yara = YaraEngine()
        sigma = SigmaEngine()
        dsl = DslEngine()
        python = PythonEngine()

        for path in sorted(base.rglob("*.yar")) + sorted(base.rglob("*.yara")):
            check(
                "yara",
                path,
                lambda p: yara.compile(filepath=str(p), externals=DEFAULT_EXTERNALS),
            )
        for path in sorted(base.rglob("*.yml")) + sorted(base.rglob("*.yaml")):
            check("sigma", path, lambda p: sigma.compile(str(p)))
        for path in sorted(base.rglob("*.json")):
            check("dsl", path, lambda p: dsl.compile(p.read_text(encoding="utf-8")))
        for path in sorted(base.rglob("*.py")):
            check("python", path, lambda p: python.compile(str(p)))

        console.print(f"\n{checked} rule(s) checked, {errors} error(s)")
        if errors:
            raise typer.Exit(code=1)

    _run_async(_test())


@app.command()
def list_tables(
    db_uri: Annotated[
        str | None, typer.Option("--db-uri", help="Database URI")
    ] = None,
    config: Annotated[
        str | None, typer.Option("--config", "-c", help="Config file (YAML)")
    ] = None,
) -> None:
    """Show tables and columns in a database."""

    async def _list() -> None:
        db_config = load_config(config).database if config else None
        database = create_database(db_uri, db_config)
        connection = await database.connect(db_uri, db_config)
        try:
            tables = await database.list_tables(connection, None)
            if not tables:
                console.print("[yellow]No tables found[/yellow]")
                return
            for table in tables:
                columns = await database.get_columns(connection, table, None)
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


@app.command()
def update_rules(
    kind: Annotated[
        str, typer.Option("--kind", help="Which rule set to update: yara, sigma or all")
    ] = "all",
    yara_dest: Annotated[
        str, typer.Option("--yara-dest", help="YARA destination directory")
    ] = "rules/external/yara",
    sigma_dest: Annotated[
        str, typer.Option("--sigma-dest", help="Sigma destination directory")
    ] = "rules/external/sigma",
    yara_url: Annotated[
        str | None, typer.Option("--yara-url", help="Override YARA archive URL")
    ] = None,
    sigma_url: Annotated[
        str | None, typer.Option("--sigma-url", help="Override Sigma archive URL")
    ] = None,
) -> None:
    """Download the official YARA and Sigma rule sets from upstream repositories.

    This command updates rule files only. Use ``vindex update-all`` to also
    refresh the public IOC feeds and the extra intel sources.
    """

    kind = kind.lower()
    if kind not in ("yara", "sigma", "all"):
        console.print("[red]--kind must be one of: yara, sigma, all[/red]")
        raise typer.Exit(code=2)

    updater = RuleUpdater()

    if kind in ("yara", "all"):
        with console.status("Downloading YARA rules..."):
            destination = updater.update_yara(source_url=yara_url, dest_dir=yara_dest)
        console.print(f"[green]YARA rules updated[/green] → {destination}")

    if kind in ("sigma", "all"):
        with console.status("Downloading Sigma rules..."):
            destination = updater.update_sigma(source_url=sigma_url, dest_dir=sigma_dest)
        console.print(f"[green]Sigma rules updated[/green] → {destination}")


@app.command()
def scenarios(
    config: Annotated[
        str | None, typer.Option("--config", "-c", help="Config file (YAML)")
    ] = None,
    check: Annotated[
        bool, typer.Option("--check", help="Validate every scenario query")
    ] = False,
) -> None:
    """List the read-only SQL correlation scenarios and optionally validate them."""

    try:
        settings = load_config(config)
        loaded = ScenarioLoader.load(settings)
    except (OSError, ValueError, VindexError) as exc:
        console.print(f"[red]Error: {exc}[/red]")
        raise typer.Exit(code=1) from None

    if not loaded:
        console.print("[yellow]No scenarios configured.[/yellow]")
        return

    failures = 0
    for scenario in loaded:
        tables = ", ".join(f"{alias}={suffix}" for alias, suffix in scenario.tables.items())
        console.print(
            f"[bold]{scenario.name}[/bold] ({scenario.severity}) "
            f"tables: {tables or '-'} source: {scenario.source or 'config'}"
        )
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
                except VindexError as exc:
                    failures += 1
                    console.print(f"  [red]{dialect}: {exc}[/red]")

    if check and failures:
        raise typer.Exit(code=1)


def _perform_update(
    config: str | None,
    only: str,
    abusech_key: str | None,
    list_sources: bool,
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

    if list_sources:
        update_config = settings.update
        console.print(
            f"[bold]base[/bold] sigma={update_config.sigma_dest} "
            f"yara={update_config.yara_dest}"
        )
        console.print(f"[bold]extra rules[/bold] {update_config.extra_rules_dir}")
        console.print(f"[bold]IOC dir[/bold] {update_config.ioc_dir}")
        console.print(f"[bold]feeds[/bold] {', '.join(update_config.feeds) or '(none)'}")
        runner = UpdateRunner(settings)
        for source in runner.sources():
            state = "on" if source.enabled else "off"
            console.print(
                f"  [{state}] {source.name:20} {source.kind:6} {source.url}"
            )
        return

    results = UpdateRunner(settings).run(only=only, auth_key=abusech_key)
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

    if results and failures == len(results):
        console.print("[red]Nothing could be updated.[/red]")
        raise typer.Exit(code=1)


@app.command()
def update(
    config: Annotated[
        str | None, typer.Option("--config", "-c", help="Config file (YAML)")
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
) -> None:
    """Update base rule sets, extra repositories and IOC feeds in one run."""

    _perform_update(config, only, abusech_key, list_sources)


@app.command("update-all")
def update_all(
    config: Annotated[
        str | None, typer.Option("--config", "-c", help="Config file (YAML)")
    ] = None,
    abusech_key: Annotated[
        str | None,
        typer.Option("--abusech-key", help="abuse.ch Auth-Key (or ABUSECH_AUTH_KEY)"),
    ] = None,
    list_sources: Annotated[
        bool, typer.Option("--list", help="Show configured sources and feeds")
    ] = False,
) -> None:
    """Update everything: YARA/Sigma rules, extra sources and IOC feeds."""

    _perform_update(config, "all", abusech_key, list_sources)


@app.command()
def update_iocs(
    feed: Annotated[
        str, typer.Option("--feed", help="Feed name, comma-separated list, or 'all'")
    ] = "all",
    dest: Annotated[
        str, typer.Option("--dest", help="Destination directory for normalized CSV files")
    ] = "rules/external/iocs",
    abusech_key: Annotated[
        str | None,
        typer.Option("--abusech-key", help="abuse.ch Auth-Key (or ABUSECH_AUTH_KEY)"),
    ] = None,
    list_feeds: Annotated[
        bool, typer.Option("--list", help="List available feeds and exit")
    ] = False,
) -> None:
    """Download public IOC feeds (abuse.ch, C2IntelFeeds, OpenPhish, ...)."""

    if list_feeds:
        for name, spec in FEEDS.items():
            marker = "key" if spec.requires_key else "free"
            console.print(f"[bold]{name:16}[/bold] [{marker}] {spec.description}")
        return

    selection = feed.strip().lower()
    if selection == "all":
        names = list(KEYLESS_FEEDS)
        names.extend(name for name, spec in FEEDS.items() if spec.requires_key)
    else:
        names = [name.strip() for name in selection.split(",") if name.strip()]

    unknown = [name for name in names if name not in FEEDS]
    if unknown:
        console.print(f"[red]Unknown feed(s): {', '.join(unknown)}[/red]")
        raise typer.Exit(code=2)

    updated = 0
    for name in names:
        spec = FEEDS[name]
        if spec.requires_key and not (abusech_key or os.environ.get("ABUSECH_AUTH_KEY")):
            console.print(
                f"[yellow]skip[/yellow] {name}: set ABUSECH_AUTH_KEY or pass --abusech-key"
            )
            continue
        try:
            with console.status(f"Downloading {name}..."):
                path, count = update_feed(name, dest, auth_key=abusech_key)
        except VindexError as exc:
            console.print(f"[yellow]skip[/yellow] {name}: {exc}")
            continue
        console.print(f"[green]{name}[/green]: {count} indicators → {path}")
        updated += 1

    if updated == 0:
        console.print("[red]No feed could be updated.[/red]")
        raise typer.Exit(code=1)


@app.command()
def list_scans(
    scan_id: Annotated[str | None, typer.Option("--scan-id", help="Filter by scan id")] = None,
    clear: Annotated[
        bool, typer.Option("--clear", help="Delete checkpoints for the given scan")
    ] = False,
    db_path: Annotated[
        str, typer.Option("--db-path", help="Checkpoint database path")
    ] = "~/.cache/vindex/checkpoints.db",
) -> None:
    """List or clear resumable scan checkpoints."""

    store = CheckpointStore(db_path)

    if clear:
        if not scan_id:
            console.print("[red]--clear requires --scan-id[/red]")
            raise typer.Exit(code=2)
        removed = store.delete(scan_id)
        console.print(f"[green]Deleted {removed} checkpoint row(s) for {scan_id}[/green]")
        return

    rows = store.list_scans(scan_id)
    if not rows:
        console.print("[yellow]No checkpoints found[/yellow]")
        return
    for row in rows:
        schema = f"{row['schema_name']}." if row["schema_name"] else ""
        console.print(
            f"{row['scan_id']}  {schema}{row['table_name']}  "
            f"offset={row['last_offset']}  rows={row['rows_processed']}  "
            f"updated={row['updated_at']}"
        )


@app.command()
def clean(
    config: Annotated[str | None, typer.Option("--config", "-c", help="Config file (YAML)")] = None,
    results: Annotated[
        str | None,
        typer.Option("--results", "-r", help="Path to scan results JSONL file"),
    ] = None,
    scan_id: Annotated[
        str | None, typer.Option("--scan-id", help="Scan ID to clean (uses latest results)")
    ] = None,
    action: Annotated[
        str,
        typer.Option(
            "--action",
            "-a",
            help="Default action for matches: quarantine, delete, restore, ignore",
        ),
    ] = "quarantine",
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Show plan without executing")
    ] = False,
    auto_yes: Annotated[
        bool, typer.Option("--yes", "-y", help="Auto-confirm without prompting")
    ] = False,
    list_quarantine: Annotated[
        bool, typer.Option("--list", help="List quarantined items")
    ] = False,
    cleanup_quarantine: Annotated[
        bool, typer.Option("--cleanup-quarantine", help="Remove old quarantine entries")
    ] = False,
    retention_days: Annotated[
        int | None, typer.Option("--retention-days", help="Days to retain quarantine")
    ] = None,
    skip_backup: Annotated[
        bool, typer.Option("--skip-backup", help="Skip DFIR backup (not recommended)")
    ] = False,
) -> None:
    """Eradication and recovery: quarantine, delete, or restore matched items."""

    async def _clean() -> None:
        settings = load_config(config)

        # Override clean settings from CLI
        if action:
            settings.clean.default_action = action
        if dry_run:
            settings.clean.dry_run = True
        if retention_days is not None:
            settings.clean.quarantine_retention_days = retention_days
        if skip_backup:
            settings.clean.skip_backup = True

        cleaner = Cleaner(settings)

        # List quarantine
        if list_quarantine:
            items = cleaner.list_quarantine(scan_id)
            if not items:
                console.print("[yellow]No quarantined items found[/yellow]")
                return
            console.print(f"\n[bold]Quarantined items ({len(items)})[/bold]:")
            for item in items:
                restored = " (restored)" if item["restored_at"] else ""
                console.print(
                    f"  {item['quarantined_at']}  {item['original_path']}  "
                    f"rule={item['match_rule_id']}  severity={item['match_severity']}{restored}"
                )
            return

        # Cleanup old quarantine
        if cleanup_quarantine:
            removed = cleaner.cleanup_quarantine(retention_days)
            console.print(f"[green]Removed {removed} old quarantine entries[/green]")
            return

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
                    # JSONLHandler writes matches directly, not wrapped in type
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
                    # Find or create ScanResult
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

        console.print(
            f"\n[bold]Cleanup complete[/bold]: {done} done, "
            f"{failed} failed, {skipped} skipped"
        )
        if failed:
            for a in executed_plan.actions:
                if a.status == "failed":
                    console.print(f"  [red]FAILED[/red] {a.description}: {a.error}")

    _run_async(_clean())


if __name__ == "__main__":
    app()
