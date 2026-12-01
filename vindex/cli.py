"""Typer CLI entrypoint for Vindex."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from vindex import __version__
from vindex.config import load_config
from vindex.core.scanner import Scanner
from vindex.db.factory import create_database
from vindex.exceptions import VindexError
from vindex.rules.compiler_cache import RuleCache
from vindex.rules.registry import discover_rule_files
from vindex.rules.yara_engine import YaraEngine
from vindex.rules.sigma_engine import SigmaEngine
from vindex.rules.dsl_engine import DslEngine
from vindex.rules.python_engine import PythonEngine
from vindex.utils.mapping import SigmaFieldMapper
from vindex.ioc.loader import IOCLoader
from vindex.ioc.matcher import IOCMatcher

app = typer.Typer(
    name="vindex",
    help="Vindex — Database scanner with Sigma, YARA, and IOC support.",
    no_args_is_help=True,
)
console = Console()


def _run_async(coro) -> None:
    """Run an async coroutine from a sync Typer command."""

    try:
        asyncio.run(coro)
    except KeyboardInterrupt:
        console.print("[yellow]Interrupted by user[/yellow]")
        raise typer.Exit(code=130)
    except VindexError as exc:
        console.print(f"[red]Error: {exc}[/red]")
        raise typer.Exit(code=1)
    except Exception as exc:  # pragma: no cover - runtime
        console.print(f"[red]Unexpected error: {exc}[/red]")
        raise typer.Exit(code=1)


@app.command()
def version() -> None:
    """Show the Vindex version."""
    console.print(f"vindex {__version__}")


@app.command()
def scan(
    config: Annotated[str | None, typer.Option("--config", "-c", help="Config file (YAML)")] = None,
    db_uri: Annotated[str | None, typer.Option("--db-uri", help="Override database URI")] = None,
    tables: Annotated[str | None, typer.Option("--tables", help="Comma-separated tables (schema.table)")] = None,
    batch_size: Annotated[int, typer.Option("--batch-size", help="Rows per batch")] = 10_000,
    workers: Annotated[int, typer.Option("--workers", help="Parallel workers")] = 4,
    resume: Annotated[bool, typer.Option("--resume", help="Resume from checkpoint")] = False,
    output: Annotated[list[str], typer.Option("--output", help="Output handler (jsonl, sarif, console, table)")] = [],
    dry_run: Annotated[bool, typer.Option("--dry-run", help="Show plan without scanning")] = False,
) -> None:
    """Run a database scan against configured rules and IOCs."""

    async def _scan() -> None:
        settings = load_config(config)
        if db_uri:
            settings.database.uri = db_uri
        if tables:
            settings.scan.tables = [t.strip() for t in tables.split(",") if t.strip()]
        settings.scan.batch_size = batch_size
        settings.scan.max_workers = workers
        settings.scan.resume = resume

        # Override output handlers if --output was passed
        if output:
            from vindex.config import OutputHandlerConfig, OutputConfig
            handlers = []
            for spec in output:
                parts = spec.split(":", 1)
                htype = parts[0]
                hpath = parts[1] if len(parts) > 1 else None
                handlers.append(OutputHandlerConfig(type=htype, path=hpath))
            settings.output.handlers = handlers

        scanner = Scanner(settings)
        await scanner.connect()

        if dry_run:
            specs = await scanner.discover_tables()
            console.print(f"[bold]Dry run[/bold] — {len(specs)} table(s) to scan:")
            for s in specs:
                console.print(f"  - {s.schema + '.' if s.schema else ''}{s.name} (~{s.row_count} rows, {len(s.columns)} columns)")
            await scanner.close()
            return

        results = await scanner.scan()

        total_matches = sum(len(r.matches) for r in results)
        total_rows = sum(r.rows_scanned for r in results)
        console.print(f"\n[bold green]Scan complete[/bold green]: {total_rows} rows scanned, {total_matches} matches")
        for r in results:
            if r.errors:
                console.print(f"[red]{r.table}: {len(r.errors)} error(s)[/red]")
                for e in r.errors:
                    console.print(f"  - {e}")
            else:
                console.print(f"  {r.schema + '.' if r.schema else ''}{r.table}: {r.rows_scanned} rows, {len(r.matches)} matches")

    _run_async(_scan())


@app.command()
def init_config(
    out: Annotated[str, typer.Option("--out", "-o", help="Output config path")] = "config.yaml",
) -> None:
    """Generate an example configuration file."""

    src = Path("config.example.yaml")
    if not src.exists():
        console.print("[red]config.example.yaml not found[/red]")
        raise typer.Exit(code=1)
    Path(out).write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
    console.print(f"[green]Config written to {out}[/green]")


@app.command()
def test_rules(
    rules_dir: Annotated[str, typer.Option("--rules-dir", help="Rules directory to validate")] = "rules",
) -> None:
    """Validate rule syntax without scanning."""

    async def _test() -> None:
        from vindex.rules.base import AbstractRuleEngine  # noqa: F401

        base = Path(rules_dir)
        if not base.exists():
            console.print(f"[yellow]Rules directory {rules_dir} does not exist[/yellow]")
            raise typer.Exit(code=0)

        errors = 0
        checked = 0

        # YARA
        yara_engine = YaraEngine()
        for f in sorted(base.rglob("*.yar")) + sorted(base.rglob("*.yara")):
            checked += 1
            try:
                yara_engine.compile(str(f))
                console.print(f"[green]OK[/green]   yara: {f}")
            except Exception as exc:
                errors += 1
                console.print(f"[red]FAIL[/red] yara: {f} — {exc}")

        # Sigma
        sigma_engine = SigmaEngine()
        for f in sorted(base.rglob("*.yml")) + sorted(base.rglob("*.yaml")):
            checked += 1
            try:
                sigma_engine.compile(str(f))
                console.print(f"[green]OK[/green]   sigma: {f}")
            except Exception as exc:
                errors += 1
                console.print(f"[red]FAIL[/red] sigma: {f} — {exc}")

        # DSL / Python — best effort
        for f in sorted(base.rglob("*.json")):
            checked += 1
            try:
                DslEngine().compile(f.read_text(encoding="utf-8"))
                console.print(f"[green]OK[/green]   dsl:   {f}")
            except Exception as exc:
                errors += 1
                console.print(f"[red]FAIL[/red] dsl:   {f} — {exc}")

        for f in sorted(base.rglob("*.py")):
            checked += 1
            try:
                PythonEngine().compile(str(f))
                console.print(f"[green]OK[/green]   python:{f}")
            except Exception as exc:
                errors += 1
                console.print(f"[red]FAIL[/red] python:{f} — {exc}")

        console.print(f"\n{checked} rule(s) checked, {errors} error(s)")
        if errors:
            raise typer.Exit(code=1)

    _run_async(_test())


@app.command()
def list_tables(
    db_uri: Annotated[str, typer.Option("--db-uri", help="Database URI")],
) -> None:
    """Show discovered tables and columns."""

    async def _list() -> None:
        database = create_database(db_uri)
        conn = await database.connect(db_uri)
        try:
            tables = await database.list_tables(conn, None)
            if not tables:
                console.print("[yellow]No tables found[/yellow]")
                return
            for table in tables:
                columns = await database.get_columns(conn, table, None)
                console.print(f"\n[bold]{table}[/bold] ({len(columns)} column(s))")
                for c in columns:
                    pk = " [PK]" if c.is_primary_key else ""
                    null = " NULL" if c.is_nullable else ""
                    console.print(f"  {c.name} ({c.type}){pk}{null}")
        finally:
            await conn.close()

    _run_async(_list())


if __name__ == "__main__":
    app()
