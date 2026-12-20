"""Custom DSL rule engine: JSON/YAML predicate rules over row columns."""

from __future__ import annotations

import asyncio
import re
from typing import Any

from vindex.db.base import RowBatch  # noqa: F401
from vindex.exceptions import RuleError
from vindex.models import ColumnInfo, RuleMatch
from vindex.rules.base import AbstractRuleEngine, CompiledRule


class DslCompiledRule(CompiledRule):
    """A compiled DSL rule."""

    def __init__(
        self,
        rule_id: str,
        source_path: str,
        column: str,
        op: str,
        value: Any,
        severity: str = "MEDIUM",
        tags: list[str] | None = None,
    ) -> None:
        self._rule_id = rule_id
        self._source_path = source_path
        self._column = column
        self._op = op
        self._value = value
        self._severity = severity
        self._tags = list(tags or [])

    @property
    def rule_id(self) -> str:
        return self._rule_id

    @property
    def rule_type(self) -> str:
        return "DSL"

    @property
    def source_path(self) -> str:
        return self._source_path

    @property
    def column(self) -> str:
        return self._column

    @property
    def op(self) -> str:
        return self._op

    @property
    def value(self) -> Any:
        return self._value

    @property
    def severity(self) -> str:
        return self._severity

    @property
    def tags(self) -> list[str]:
        return self._tags


class DslEngine(AbstractRuleEngine):
    """DSL rules: ``{"column": "...", "op": "...", "value": "..."}``."""

    _OPS = {
        "eq": lambda a, b: a == b,
        "ne": lambda a, b: a != b,
        "gt": lambda a, b: _cmp_order(a, b, lambda x, y: x > y),
        "lt": lambda a, b: _cmp_order(a, b, lambda x, y: x < y),
        "gte": lambda a, b: _cmp_order(a, b, lambda x, y: x >= y),
        "lte": lambda a, b: _cmp_order(a, b, lambda x, y: x <= y),
        "contains": lambda a, b: isinstance(a, str) and str(b) in a,
        "startswith": lambda a, b: isinstance(a, str) and a.startswith(str(b)),
        "endswith": lambda a, b: isinstance(a, str) and a.endswith(str(b)),
        "in": lambda a, b: a in list(b) if isinstance(b, (list, tuple)) else False,
        "regex": lambda a, b: _regex_match(a, b),
        "like": lambda a, b: _like_match(a, b),
    }

    # -- AbstractRuleEngine -------------------------------------------------

    def compile(self, rule_source: Any) -> CompiledRule:
        """Compile a DSL rule dict into a :class:`DslCompiledRule`."""

        if isinstance(rule_source, str):
            import json

            try:
                rule_source = json.loads(rule_source)
            except json.JSONDecodeError as exc:
                raise RuleError(f"Invalid DSL JSON: {exc}") from exc

        if not isinstance(rule_source, dict):
            raise RuleError("DSL rule source must be a dict or JSON object")

        column = rule_source.get("column")
        op = rule_source.get("op")
        value = rule_source.get("value")
        if not column or not op or value is None:
            raise RuleError("DSL rule requires column, op, and value")
        if op not in self._OPS:
            raise RuleError(f"Unsupported DSL operator: {op}")

        rule_id = f"dsl:{column}:{op}"
        return DslCompiledRule(
            rule_id=rule_id,
            source_path=str(rule_source.get("source", "inline")),
            column=str(column),
            op=str(op),
            value=value,
            severity=str(rule_source.get("severity", "MEDIUM")),
            tags=list(rule_source.get("tags", []) or []),
        )

    async def scan_batch(
        self, batch: RowBatch, compiled: CompiledRule
    ) -> list[RuleMatch]:
        """Scan a row batch with a compiled DSL rule."""

        if not isinstance(compiled, DslCompiledRule):
            raise RuleError("DslEngine received a non-DSL compiled rule")

        return await asyncio.to_thread(self._scan_batch_sync, batch, compiled)

    def _scan_batch_sync(
        self, batch: RowBatch, compiled: DslCompiledRule
    ) -> list[RuleMatch]:
        rule: DslCompiledRule = compiled
        matches: list[RuleMatch] = []
        fn = self._OPS[rule.op]

        for index, row in enumerate(batch.rows):
            cell = row.get(rule.column)
            try:
                hit = fn(cell, rule.value)
            except Exception:
                hit = False
            if hit:
                matches.append(
                    RuleMatch(
                        rule_id=rule.rule_id,
                        rule_type="DSL",
                        rule_name=f"{rule.column} {rule.op} {rule.value!r}",
                        severity=rule.severity,
                        tags=rule.tags,
                        meta={"source": rule.source_path},
                        matched_data={rule.column: cell},
                        row_pk=batch.pk_values[index] if batch.pk_values else row.get("id"),
                        row_index=index,
                        table=batch.table,
                    )
                )
        return matches

    def get_applicable_columns(self, columns: list[ColumnInfo]) -> list[str]:
        """DSL applies to all columns (operator decides type compatibility)."""

        return [c.name for c in columns]


def _regex_match(cell: Any, pattern: Any) -> bool:
    if not isinstance(cell, str):
        return False
    try:
        return re.search(str(pattern), cell) is not None
    except re.error:
        return False


def _like_match(cell: Any, pattern: Any) -> bool:
    if not isinstance(cell, str):
        return False
    sql_like = str(pattern).replace("%", ".*").replace("_", ".")
    try:
        return re.fullmatch(sql_like, cell) is not None
    except re.error:
        return False


def _cmp_order(a: Any, b: Any, fn) -> bool:
    try:
        return fn(a, b)
    except TypeError:
        return False
