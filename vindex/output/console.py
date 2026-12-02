"""Console output handler: Rich-based structured logging."""

from __future__ import annotations

from vindex.exceptions import OutputError
from vindex.models import RuleMatch, ScanResult
from vindex.output.base import AbstractOutputHandler


class ConsoleHandler(AbstractOutputHandler):
    """Writes matches and results to the console using Rich."""

    def __init__(self, level: str = "info") -> None:
        self.level = level.lower()
        self._console = None
        self._matches = 0

    def _get_console(self):
        if self._console is None:
            try:
                from rich.console import Console  # type: ignore

                self._console = Console()
            except ImportError as exc:
                raise OutputError(
                    "rich is not installed. Install it with `pip install rich`."
                ) from exc
        return self._console

    def write_match(self, match: RuleMatch) -> None:
        console = self._get_console()
        self._matches += 1
        console.print(
            f"[bold]{match.severity}[/bold] {match.rule_type} | "
            f"{match.rule_name} | table={match.table} | pk={match.row_pk}"
        )

    def write_result(self, result: ScanResult) -> None:
        console = self._get_console()
        # Skip tables with no findings, and incremental file/log chunks that
        # carry no real totals (rows_scanned=0), to keep the console readable.
        if not result.matches and not result.errors:
            return
        if result.rows_scanned == 0 and not result.errors:
            return
        console.print(
            f"[dim]Table {result.table}: {result.rows_scanned:,} rows scanned, "
            f"{len(result.matches)} matches[/dim]"
        )
        for err in result.errors:
            console.print(f"[red]Error: {err}[/red]")

    def finalize(self) -> None:
        if self._console is not None:
            self._console.print(f"\n[bold green]Total matches: {self._matches}[/bold green]")
