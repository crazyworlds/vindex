"""Typer CLI entrypoint for Vindex."""

from __future__ import annotations

import typer

from vindex import __version__

app = typer.Typer(
    name="vindex",
    help="Vindex — Database scanner with Sigma, YARA, and IOC support.",
    no_args_is_help=True,
)


@app.command()
def version() -> None:
    """Show the Vindex version."""
    typer.echo(f"vindex {__version__}")


@app.command()
def scan(
    config: str | None = typer.Option(None, "--config", "-c", help="Config file (YAML)"),
    db_uri: str | None = typer.Option(None, "--db-uri", help="Override database URI"),
    tables: str | None = typer.Option(None, "--tables", help="Comma-separated tables"),
    batch_size: int = typer.Option(10000, "--batch-size", help="Rows per batch"),
    workers: int = typer.Option(4, "--workers", help="Parallel workers"),
    resume: bool = typer.Option(False, "--resume", help="Resume from checkpoint"),
    output: list[str] = typer.Option([], "--output", help="Output handler (jsonl, sarif, console, table)"),
) -> None:
    """Run a database scan (implementation pending)."""

    typer.echo("vindex scan: not yet implemented")
    typer.echo(f"  config: {config}")
    typer.echo(f"  db-uri: {db_uri}")
    typer.echo(f"  tables: {tables}")
    typer.echo(f"  batch-size: {batch_size}")
    typer.echo(f"  workers: {workers}")
    typer.echo(f"  resume: {resume}")
    typer.echo(f"  output: {output}")


@app.command()
def init_config(
    out: str = typer.Option("config.yaml", "--out", "-o", help="Output config path"),
) -> None:
    """Generate an example configuration file."""

    from pathlib import Path

    src = Path("config.example.yaml")
    if src.exists():
        content = src.read_text(encoding="utf-8")
        Path(out).write_text(content, encoding="utf-8")
        typer.echo(f"Config written to {out}")
    else:
        typer.echo("config.example.yaml not found", err=True)
        raise typer.Exit(code=1)


@app.command()
def test_rules(
    rules_dir: str = typer.Option("rules", "--rules-dir", help="Rules directory to validate"),
) -> None:
    """Validate rule syntax without scanning (implementation pending)."""

    typer.echo(f"vindex test-rules: not yet implemented (rules_dir={rules_dir})")


@app.command()
def list_tables(
    db_uri: str = typer.Option(..., "--db-uri", help="Database URI"),
) -> None:
    """Show discovered tables and columns (implementation pending)."""

    typer.echo(f"vindex list-tables: not yet implemented (db_uri={db_uri})")


if __name__ == "__main__":
    app()
