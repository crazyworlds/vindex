"""Core dataclasses shared across Vindex components."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any


@dataclass
class ColumnInfo:
    """Metadata for a single table column."""

    name: str
    type: str  # vendor-specific type string
    generic_type: str  # TEXT | BINARY | NUMERIC | TEMPORAL | BOOLEAN | JSON | OTHER
    is_nullable: bool
    is_primary_key: bool


@dataclass
class RowBatch:
    """A batch of rows streamed from a table."""

    rows: list[dict[str, Any]]
    table: str
    schema: str | None = None
    offset: int = 0
    pk_values: list[Any] | None = None


@dataclass
class TableSpec:
    """Description of a table to scan."""

    name: str
    schema: str | None = None
    columns: list[ColumnInfo] = field(default_factory=list)
    row_count: int = 0


@dataclass
class RuleMatch:
    """A single match produced by a rule engine."""

    rule_id: str
    # YARA | SIGMA_SQL | SIGMA_MEMORY | DSL | PYTHON | IOC | DB_OBJECT | CORRELATION
    rule_type: str
    rule_name: str
    severity: str  # INFO | LOW | MEDIUM | HIGH | CRITICAL
    tags: list[str] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)
    matched_data: dict[str, Any] = field(default_factory=dict)
    row_pk: Any = None
    row_index: int | None = None
    table: str = ""
    # Scan module that produced the match: db | files | logs | evtx |
    # memory | container. Empty for matches built by callers that do not set it.
    origin: str = ""
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class ScanResult:
    """Aggregated result for a scanned table."""

    table: str
    schema: str | None
    rows_scanned: int
    matches: list[RuleMatch] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    # Coverage counters, used by the HTML report to show what was scanned and
    # how much work each module did. They default to zero for callers that do
    # not track them (tests, custom scanners).
    columns_scanned: int = 0
    bytes_scanned: int = 0
    files_scanned: int = 0
    duration: float = 0.0
