"""Log-file scanner: parse lines, evaluate Sigma rules and match IOCs."""

from __future__ import annotations

import asyncio
import gzip
from pathlib import Path

from vindex.config import VindexSettings
from vindex.core.logparse import parse_line
from vindex.core.paths import expand_paths
from vindex.exceptions import VindexError
from vindex.ioc.matcher import IOCMatcher
from vindex.models import RuleMatch, ScanResult
from vindex.rules.sigma_engine import SigmaCompiledRule, SigmaEngine

_FORMATS = {"auto", "apache", "nginx", "combined", "json", "syslog", "kv", "raw"}
_EXCERPT = 500


class LogScanner:
    """Scans log files line by line with Sigma rules and IOC indicators."""

    def __init__(
        self,
        settings: VindexSettings,
        sigma_engine: SigmaEngine,
        sigma_rules: list[SigmaCompiledRule],
        ioc_matcher: IOCMatcher | None,
    ) -> None:
        self.settings = settings
        self.config = settings.logs
        self.sigma_engine = sigma_engine
        self.sigma_rules = sigma_rules
        self.ioc_matcher = ioc_matcher
        fmt = self.config.format.lower()
        if fmt not in _FORMATS:
            raise VindexError(
                f"Unknown logs.format {self.config.format!r}. "
                f"Available: {', '.join(sorted(_FORMATS))}"
            )
        self.format = "apache" if fmt == "combined" else fmt

    async def scan(self) -> list[ScanResult]:
        if not self.config.paths:
            raise VindexError(
                "The logs module is enabled but logs.paths is empty. "
                "Set logs.paths or use --logs PATH."
            )

        paths = list(expand_paths(self.config.paths, exclude=self.config.exclude))
        semaphore = asyncio.Semaphore(max(1, self.settings.scan.max_workers))

        async def _one(path: Path) -> tuple[list[RuleMatch], int, str | None]:
            async with semaphore:
                return await asyncio.to_thread(self._scan_file, path)

        raw = await asyncio.gather(*(_one(path) for path in paths))
        matches: list[RuleMatch] = []
        errors: list[str] = []
        lines = 0
        for found, count, error in raw:
            matches.extend(found)
            lines += count
            if error:
                errors.append(error)

        return [
            ScanResult(
                table="logs",
                schema=None,
                rows_scanned=lines,
                matches=matches,
                errors=errors,
            )
        ]

    def _scan_file(self, path: Path) -> tuple[list[RuleMatch], int, str | None]:
        matches: list[RuleMatch] = []
        lines = 0
        try:
            opener = gzip.open if path.suffix.lower() == ".gz" else open
            with opener(path, "rt", encoding="utf-8", errors="replace") as handle:
                for line_no, raw_line in enumerate(handle, start=1):
                    lines += 1
                    line = raw_line.rstrip("\r\n")
                    if not line:
                        continue
                    if self.config.max_line_length:
                        line = line[: self.config.max_line_length]
                    try:
                        fields, fmt = parse_line(line, self.format)
                    except ValueError as exc:
                        return matches, lines, f"{path}: {exc}"
                    matches.extend(self._match_sigma(path, line_no, line, fields, fmt))
                    if self.ioc_matcher is not None and self.config.ioc_matching:
                        matches.extend(
                            self._match_iocs(path, line_no, line, fmt, fields)
                        )
        except OSError as exc:
            return matches, lines, f"{path}: {exc}"
        return matches, lines, None

    def _match_sigma(
        self,
        path: Path,
        line_no: int,
        line: str,
        fields: dict[str, object],
        fmt: str,
    ) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        for rule in self.sigma_rules:
            if not self.sigma_engine.evaluate(rule, fields):
                continue
            matches.append(
                RuleMatch(
                    rule_id=rule.rule_id,
                    rule_type="SIGMA_MEMORY",
                    rule_name=rule.title,
                    severity=rule.level,
                    tags=list(rule.tags),
                    meta={
                        "module": "logs",
                        "source": rule.rule_id.removeprefix("sigma:"),
                        "file": str(path),
                        "line": line_no,
                        "log_format": fmt,
                    },
                    matched_data={"line": line[:_EXCERPT], "log_format": fmt},
                    row_pk=line_no,
                    table=str(path),
                )
            )
        return matches

    def _match_iocs(
        self,
        path: Path,
        line_no: int,
        line: str,
        fmt: str,
        fields: dict[str, object] | None = None,
    ) -> list[RuleMatch]:
        assert self.ioc_matcher is not None
        matches: list[RuleMatch] = []
        seen: set[str] = set()
        row: dict[str, str] = {"line": line}
        user_agent = fields.get("user_agent") if fields else None
        if user_agent is not None:
            row["user_agent"] = str(user_agent)
        for match in self.ioc_matcher.match_row(row, list(row)):
            if match.rule_id in seen:
                continue
            seen.add(match.rule_id)
            match.table = str(path)
            match.row_pk = line_no
            match.meta["module"] = "logs"
            match.meta["file"] = str(path)
            match.meta["line"] = line_no
            match.meta["log_format"] = fmt
            match.matched_data = {
                "file": str(path),
                "line_number": line_no,
                "line": line[:_EXCERPT],
            }
            matches.append(match)
        return matches
