"""Read-only SQL scenarios for cross-table correlation.

The per-row engines cannot join tables: a rule sees one row of one table. Many
post-exploitation questions need a join instead — "which administrator account
was created in the last 30 days?", "which Joomla users are in the Super Users
group?", "which employee has the SuperAdmin profile?".

A scenario is a YAML file (or an inline entry in the configuration) with one
read-only query per database dialect and a mapping from table aliases to table
name suffixes. The runner resolves the aliases against the tables it discovered
(so ``users`` matches ``wp_users`` or ``salsta_users``), substitutes quoted
identifiers, enforces a single SELECT, and emits one finding per returned row.
"""

from __future__ import annotations

import datetime as dt
import re
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Any

import yaml

from vindex.config import ScenarioConfig, VindexSettings
from vindex.db.base import AbstractConnection, AbstractDatabase
from vindex.exceptions import VindexError
from vindex.models import RuleMatch

_ALLOWED_START = re.compile(r"^\s*(?:select|with)\b", re.IGNORECASE)
_FORBIDDEN = re.compile(
    r"\b(?:insert|update|delete|drop|alter|create|truncate|grant|revoke|attach|"
    r"detach|pragma|vacuum|copy|call|exec|execute|merge|set|use|lock|unlock|"
    r"reindex|into|outfile|dumpfile|load_file|pg_read_file|pg_ls_dir|"
    r"lo_import|lo_export|dblink|pg_sleep|benchmark|sleep|xp_cmdshell|"
    r"sys_exec|sys_eval)\b",
    re.IGNORECASE,
)
_COMMENT = re.compile(r"(--|/\*)")
_LIMIT = re.compile(r"\blimit\s+\d+\s*$", re.IGNORECASE)
_ALIAS = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class ScenarioLoader:
    """Loads scenarios from directories and inline configuration."""

    @staticmethod
    def load(settings: VindexSettings) -> list[ScenarioConfig]:
        scenarios: dict[str, ScenarioConfig] = {}

        for directory in settings.scenarios.dirs:
            base = Path(directory).expanduser()
            if not base.exists():
                continue
            for path in sorted(base.rglob("*.yml")) + sorted(base.rglob("*.yaml")):
                for scenario in _load_file(path):
                    scenarios[scenario.name] = scenario

        for scenario in settings.scenarios.inline:
            scenarios[scenario.name] = scenario.model_copy(update={"source": "config"})

        return [scenario for scenario in scenarios.values() if scenario.enabled]


def _load_file(path: Path) -> list[ScenarioConfig]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise VindexError(f"Cannot read scenario {path}: {exc}") from exc

    if data is None:
        return []
    items = data if isinstance(data, list) else [data]
    scenarios: list[ScenarioConfig] = []
    for item in items:
        if not isinstance(item, dict):
            raise VindexError(f"Scenario {path} must contain a mapping")
        scenario = ScenarioConfig.model_validate(item)
        scenario.source = str(path)
        if not any((scenario.query, scenario.mysql, scenario.postgresql, scenario.sqlite)):
            raise VindexError(f"Scenario {path} has no query")
        scenarios.append(scenario)
    return scenarios


def _select_query(scenario: ScenarioConfig, dialect: str) -> str | None:
    return getattr(scenario, dialect, None) or scenario.query


def resolve_tables(
    aliases: dict[str, str], tables: list[str]
) -> tuple[dict[str, str], list[str], dict[str, list[str]]]:
    """Resolve alias -> suffix against discovered table names.

    Returns ``(resolved, missing, ambiguous)``. An exact name wins; otherwise a
    single ``<prefix>_<suffix>`` match is used. Multiple matches are reported as
    ambiguous instead of guessing.
    """

    exact = {name.lower(): name for name in tables}
    resolved: dict[str, str] = {}
    missing: list[str] = []
    ambiguous: dict[str, list[str]] = {}

    for alias, suffix in aliases.items():
        if not _ALIAS.match(alias):
            raise VindexError(f"Invalid table alias {alias!r}")
        wanted = suffix.lower()
        if wanted in exact:
            resolved[alias] = exact[wanted]
            continue
        candidates = [name for name in tables if name.lower().endswith(f"_{wanted}")]
        if len(candidates) == 1:
            resolved[alias] = candidates[0]
        elif not candidates:
            missing.append(suffix)
        else:
            # Prefer the shortest match: ``salsta_users`` beats
            # ``salsta_action_logs_users``. Only report ambiguity when two
            # candidates are equally specific.
            candidates.sort(key=lambda name: (len(name), name.lower()))
            if len(candidates[0]) < len(candidates[1]):
                resolved[alias] = candidates[0]
            else:
                ambiguous[alias] = sorted(candidates)

    return resolved, missing, ambiguous


def validate_query(sql: str) -> str:
    """Return the statement without a trailing semicolon, or raise."""

    body = sql.strip()
    if body.endswith(";"):
        body = body[:-1].rstrip()
    if _ALLOWED_START.match(body) is None:
        raise VindexError("Scenario must be a SELECT or WITH query")
    without_strings = re.sub(r"'(?:''|[^'])*'", "''", body)
    if ";" in without_strings:
        raise VindexError("Scenario must contain a single statement")
    if _COMMENT.search(without_strings):
        raise VindexError("Scenario must not contain SQL comments")
    forbidden = _FORBIDDEN.search(without_strings)
    if forbidden is not None:
        raise VindexError(f"Scenario contains a non read-only keyword: {forbidden.group(0)}")
    return body


def _jsonable(value: Any) -> Any:
    if isinstance(value, (dt.datetime, dt.date, dt.time)):
        return value.isoformat()
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return f"<{len(bytes(value))} bytes>"
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _jsonable_row(row: dict[str, Any]) -> dict[str, Any]:
    return {str(key): _jsonable(value) for key, value in row.items()}


@dataclass
class ScenarioOutcome:
    name: str
    matches: list[RuleMatch] = field(default_factory=list)
    rows: int = 0
    skipped: bool = False
    error: str | None = None


class ScenarioEngine:
    """Runs one scenario against a database connection."""

    def __init__(
        self,
        database: AbstractDatabase,
        default_limit: int = 500,
    ) -> None:
        self.database = database
        self.default_limit = default_limit

    async def run(
        self,
        connection: AbstractConnection,
        scenario: ScenarioConfig,
        tables: list[str],
    ) -> ScenarioOutcome:
        dialect = getattr(self.database, "dialect", "sqlite")
        sql = _select_query(scenario, dialect)
        if not sql:
            # Dialect-specific scenarios (e.g. MySQL-only) are not applicable to
            # other engines: skip them instead of reporting an error.
            return ScenarioOutcome(scenario.name, skipped=True)

        try:
            resolved, missing, ambiguous = resolve_tables(scenario.tables, tables)
        except VindexError as exc:
            return ScenarioOutcome(scenario.name, error=str(exc))

        if missing:
            return ScenarioOutcome(scenario.name, skipped=True)
        if ambiguous:
            detail = "; ".join(
                f"{alias}: {', '.join(candidates)}" for alias, candidates in ambiguous.items()
            )
            return ScenarioOutcome(
                scenario.name, error=f"Ambiguous table alias: {detail}"
            )

        for alias, table in resolved.items():
            sql = sql.replace("{" + alias + "}", self.database.quote_identifier(table))

        leftover = re.search(r"\{[A-Za-z_][A-Za-z0-9_]*\}", sql)
        if leftover is not None:
            return ScenarioOutcome(
                scenario.name, error=f"Unresolved table placeholder {leftover.group(0)}"
            )

        try:
            body = validate_query(sql)
        except VindexError as exc:
            return ScenarioOutcome(scenario.name, error=str(exc))

        limit = scenario.limit or self.default_limit
        if limit > 0 and _LIMIT.search(body) is None:
            body = f"{body} LIMIT {int(limit)}"

        try:
            rows = await self.database.fetch_all(connection, body)
        except Exception as exc:  # pragma: no cover - driver specific
            return ScenarioOutcome(
                scenario.name, error=f"{type(exc).__name__}: {exc}"
            )

        matches: list[RuleMatch] = []
        for row in rows:
            data = _jsonable_row(row)
            matches.append(
                RuleMatch(
                    rule_id=f"scenario:{scenario.name}",
                    rule_type="SCENARIO",
                    rule_name=scenario.name,
                    severity=scenario.severity.upper(),
                    tags=list(scenario.tags),
                    meta={
                        "source": scenario.source,
                        "description": scenario.description,
                    },
                    matched_data=data,
                    row_pk=data.get("id") or data.get("user_id") or data.get("uid"),
                    table=f"scenario:{scenario.name}",
                )
            )

        return ScenarioOutcome(scenario.name, matches=matches, rows=len(rows))
