"""Sigma rule engine: SQL translation and in-memory evaluation."""

from __future__ import annotations

from typing import Any

from vindex.db.base import RowBatch  # noqa: F401
from vindex.models import ColumnInfo, RuleMatch
from vindex.rules.base import AbstractRuleEngine, CompiledRule
from vindex.utils.mapping import SigmaFieldMapper
from vindex.exceptions import RuleError


class SigmaCompiledRule(CompiledRule):
    """A compiled Sigma rule."""

    def __init__(
        self,
        rule_id: str,
        source_path: str,
        title: str,
        level: str,
        tags: list[str],
        detection: Any,
        sql_where: str | None = None,
    ) -> None:
        self._rule_id = rule_id
        self._source_path = source_path
        self._title = title
        self._level = level
        self._tags = list(tags)
        self._detection = detection
        self._sql_where = sql_where

    @property
    def rule_id(self) -> str:
        return self._rule_id

    @property
    def rule_type(self) -> str:
        return "SIGMA_MEMORY"

    @property
    def title(self) -> str:
        return self._title

    @property
    def level(self) -> str:
        return self._level

    @property
    def tags(self) -> list[str]:
        return self._tags

    @property
    def detection(self) -> Any:
        return self._detection

    @property
    def sql_where(self) -> str | None:
        """Translated SQL WHERE clause (None if SQL translation unavailable)."""

        return self._sql_where


class SigmaEngine(AbstractRuleEngine):
    """Sigma rules: SQL push-down or in-memory evaluation via sigma-py."""

    def __init__(self, mode: str = "auto", mapper: SigmaFieldMapper | None = None) -> None:
        self.mode = mode  # sql | memory | auto
        self.mapper = mapper or SigmaFieldMapper()

    # -- AbstractRuleEngine -------------------------------------------------

    def compile(self, rule_source: Any) -> CompiledRule:
        """Compile a Sigma YAML source file into a :class:`SigmaCompiledRule`."""

        import yaml  # always available

        source_path = str(rule_source)
        try:
            with open(source_path, "r", encoding="utf-8") as fh:
                raw = yaml.safe_load(fh) or {}
        except OSError as exc:
            raise RuleError(f"Cannot read Sigma rule {source_path}: {exc}") from exc

        rule_id = f"sigma:{source_path}"
        title = str(raw.get("title", source_path))
        level = str(raw.get("level", "MEDIUM")).upper()
        tags = list(raw.get("tags", []) or [])
        detection = raw.get("detection")

        sql_where: str | None = None
        if self.mode in ("sql", "auto"):
            sql_where = self._translate_to_sql(raw)

        return SigmaCompiledRule(
            rule_id=rule_id,
            source_path=source_path,
            title=title,
            level=level,
            tags=tags,
            detection=detection,
            sql_where=sql_where,
        )

    async def scan_batch(
        self, batch: RowBatch, compiled: CompiledRule
    ) -> list[RuleMatch]:
        """Evaluate a compiled Sigma rule in memory over a row batch."""

        if not isinstance(compiled, SigmaCompiledRule):
            raise RuleError("SigmaEngine received a non-Sigma compiled rule")

        sigma_rule: SigmaCompiledRule = compiled
        matches: list[RuleMatch] = []

        for row in batch.rows:
            if self._evaluate(row, sigma_rule.detection, batch):
                matches.append(
                    RuleMatch(
                        rule_id=sigma_rule.rule_id,
                        rule_type="SIGMA_MEMORY",
                        rule_name=sigma_rule.title,
                        severity=sigma_rule.level,
                        tags=sigma_rule.tags,
                        meta={"source": sigma_rule.source_path},
                        matched_data={},
                        row_pk=row.get("id"),
                        table=batch.table,
                    )
                )
        return matches

    def get_applicable_columns(self, columns: list[ColumnInfo]) -> list[str]:
        """Sigma applies to any column that can be mapped from a field name."""

        return [c.name for c in columns]

    # -- internals ----------------------------------------------------------

    def _translate_to_sql(self, raw: dict[str, Any]) -> str | None:
        """Translate a Sigma rule to a SQL WHERE clause using sigma-py if available.

        Returns None when sigma-py is not installed or translation fails.
        """

        try:
            from sigma import Sigma  # type: ignore
        except ImportError:
            return None

        try:
            engine = Sigma()
            # sigma-py API is version-dependent; attempt common entry points.
            result = engine.convert(raw)  # type: ignore[attr-defined]
            if isinstance(result, str):
                return result
            if isinstance(result, dict):
                return result.get("query") or result.get("where")
        except Exception:
            return None
        return None

    def _evaluate(
        self, row: dict[str, Any], detection: Any, batch: RowBatch
    ) -> bool:
        """Evaluate Sigma detection expressions against a single row.

        Supports a small, safe subset: selection keys with comparison expressions
        combined by AND/OR/NOT in the ``condition`` string.
        """

        if not isinstance(detection, dict):
            return False

        condition = str(detection.get("condition", "") or "")
        selections = detection.get("selection", {})

        if not condition or not selections:
            return False

        # Map row keys to Sigma field names for comparison.
        eval_row: dict[str, Any] = {}
        for key, value in row.items():
            eval_row[key] = value

        # Evaluate simple expressions: field operator value.
        # Supported: column == value, column != value, column contains value,
        # column in (v1, v2), column matches regex /pattern/.
        try:
            return self._eval_condition(condition, selections, eval_row)
        except Exception:
            return False

    def _eval_condition(
        self,
        condition: str,
        selections: dict[str, Any],
        row: dict[str, Any],
    ) -> bool:
        """Very small, safe boolean expression evaluator for Sigma conditions."""

        # Tokenise condition into selection refs and operators.
        tokens = condition.replace("(", " ( ").replace(")", " ) ").split()
        return self._parse_or(tokens, selections, row, 0)[0]

    def _parse_or(
        self, tokens: list[str], selections: dict[str, Any], row: dict[str, Any], i: int
    ) -> tuple[bool, int]:
        left, i = self._parse_and(tokens, selections, row, i)
        while i < len(tokens) and tokens[i] in ("or", "OR"):
            right, i = self._parse_and(tokens, selections, row, i + 1)
            left = left or right
        return left, i

    def _parse_and(
        self, tokens: list[str], selections: dict[str, Any], row: dict[str, Any], i: int
    ) -> tuple[bool, int]:
        left, i = self._parse_primary(tokens, selections, row, i)
        while i < len(tokens) and tokens[i] in ("and", "AND"):
            right, i = self._parse_primary(tokens, selections, row, i + 1)
            left = left and right
        return left, i

    def _parse_primary(
        self, tokens: list[str], selections: dict[str, Any], row: dict[str, Any], i: int
    ) -> tuple[bool, int]:
        if i >= len(tokens):
            return False, i
        if tokens[i] == "(":
            value, i = self._parse_or(tokens, selections, row, i + 1)
            if i < len(tokens) and tokens[i] == ")":
                i += 1
            return value, i
        if tokens[i] in ("not", "NOT"):
            value, i = self._parse_primary(tokens, selections, row, i + 1)
            return not value, i
        # selection reference
        ref = tokens[i]
        sel = selections.get(ref)
        if sel is None:
            return False, i + 1
        return self._eval_selection(sel, row), i + 1

    def _eval_selection(self, sel: Any, row: dict[str, Any]) -> bool:
        if isinstance(sel, dict):
            return all(self._cmp(field, op, value, row) for field, (op, value) in sel.items())
        return False

    def _cmp(
        self, field: str, op: str, value: Any, row: dict[str, Any]
    ) -> bool:
        cell = row.get(field)
        op = op.lower()
        if op == "eq" or op == "=":
            return cell == value
        if op == "ne" or op == "!=":
            return cell != value
        if op == "contains":
            return isinstance(cell, str) and str(value) in cell
        if op == "startswith":
            return isinstance(cell, str) and cell.startswith(str(value))
        if op == "endswith":
            return isinstance(cell, str) and cell.endswith(str(value))
        if op == "in":
            return cell in list(value) if isinstance(value, (list, tuple)) else False
        if op == "matches" or op == "regex":
            import re

            try:
                return isinstance(cell, str) and re.search(str(value), cell) is not None
            except re.error:
                return False
        if op in ("gt", ">"):
            return _cmp_order(cell, value, lambda a, b: a > b)
        if op in ("lt", "<"):
            return _cmp_order(cell, value, lambda a, b: a < b)
        if op in ("gte", ">="):
            return _cmp_order(cell, value, lambda a, b: a >= b)
        if op in ("lte", "<="):
            return _cmp_order(cell, value, lambda a, b: a <= b)
        return False


def _cmp_order(cell: Any, value: Any, fn) -> bool:
    try:
        return fn(cell, value)  # type: ignore[misc]
    except TypeError:
        return False
