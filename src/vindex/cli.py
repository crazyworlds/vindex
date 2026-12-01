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
def scan() -> None:
    """Run a database scan (implementation pending)."""
    typer.echo("scan command not yet implemented")


if __name__ == "__main__":
    app()
