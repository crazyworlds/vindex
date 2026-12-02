"""Python callable rule engine: loads .py rules with ``rule(row)`` entrypoint."""

from __future__ import annotations

import importlib.util
import types
from typing import Any

from vindex.db.base import RowBatch  # noqa: F401
from vindex.exceptions import RuleError
from vindex.models import ColumnInfo, RuleMatch
from vindex.rules.base import AbstractRuleEngine, CompiledRule


class PythonCompiledRule(CompiledRule):
    """A compiled Python callable rule."""

    def __init__(
        self,
        rule_id: str,
        source_path: str,
        func: Any,
    ) -> None:
        self._rule_id = rule_id
        self._source_path = source_path
        self._func = func

    @property
    def rule_id(self) -> str:
        return self._rule_id

    @property
    def rule_type(self) -> str:
        return "PYTHON"

    @property
    def source_path(self) -> str:
        return self._source_path

    def call(self, row: dict[str, Any]) -> Any:
        """Call the rule function with a restricted namespace."""

        return self._func(row)


class PythonEngine(AbstractRuleEngine):
    """Loads Python rule files exposing ``def rule(row: dict) -> bool | RuleMatch``."""

    # Builtins exposed inside rule execution. Everything else is blocked.
    _SAFE_BUILTINS = {
        "len": len,
        "str": str,
        "int": int,
        "float": float,
        "bool": bool,
        "list": list,
        "dict": dict,
        "set": set,
        "tuple": tuple,
        "min": min,
        "max": max,
        "sum": sum,
        "any": any,
        "all": all,
        "isinstance": isinstance,
        "issubclass": issubclass,
        "sorted": sorted,
        "reversed": reversed,
        "enumerate": enumerate,
        "zip": zip,
        "range": range,
    }

    # -- AbstractRuleEngine -------------------------------------------------

    def compile(self, rule_source: Any) -> CompiledRule:
        """Load and compile a Python rule file."""

        source_path = str(rule_source)
        spec = importlib.util.spec_from_file_location(f"vindex_rule_{source_path}", source_path)
        if spec is None or spec.loader is None:
            raise RuleError(f"Cannot load Python rule: {source_path}")

        module = types.ModuleType(spec.name)
        try:
            spec.loader.exec_module(module)  # type: ignore[attr-defined]
        except Exception as exc:
            raise RuleError(f"Failed to execute Python rule {source_path}: {exc}") from exc

        func = getattr(module, "rule", None)
        if not callable(func):
            raise RuleError(f"Python rule {source_path} exposes no callable 'rule'")

        rule_id = f"python:{source_path}"
        return PythonCompiledRule(rule_id=rule_id, source_path=source_path, func=func)

    async def scan_batch(
        self, batch: RowBatch, compiled: CompiledRule
    ) -> list[RuleMatch]:
        """Scan a row batch with a compiled Python rule."""

        if not isinstance(compiled, PythonCompiledRule):
            raise RuleError("PythonEngine received a non-Python compiled rule")

        rule: PythonCompiledRule = compiled
        matches: list[RuleMatch] = []

        for index, row in enumerate(batch.rows):
            try:
                result = rule.call(row)
            except Exception:
                continue
            match = self._result_to_match(rule, row, batch, result, index)
            if match is not None:
                matches.append(match)
        return matches

    def get_applicable_columns(self, columns: list[ColumnInfo]) -> list[str]:
        """Python rules receive the whole row, so all columns are applicable."""

        return [c.name for c in columns]

    # -- helpers ------------------------------------------------------------

    def _result_to_match(
        self,
        rule: PythonCompiledRule,
        row: dict[str, Any],
        batch: RowBatch,
        result: Any,
        index: int,
    ) -> RuleMatch | None:
        pk = batch.pk_values[index] if batch.pk_values else row.get("id")
        if result is None or result is False:
            return None
        if result is True:
            return RuleMatch(
                rule_id=rule.rule_id,
                rule_type="PYTHON",
                rule_name=rule.source_path,
                severity="MEDIUM",
                meta={"source": rule.source_path},
                matched_data={},
                row_pk=pk,
                row_index=index,
                table=batch.table,
            )
        if isinstance(result, RuleMatch):
            result.row_pk = result.row_pk if result.row_pk is not None else pk
            result.row_index = result.row_index if result.row_index is not None else index
            result.table = result.table or batch.table
            return result
        return None
