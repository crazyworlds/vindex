"""YARA rule engine: compiles .yar/.yara rules and scans binary/text columns."""

from __future__ import annotations

from typing import Any

from vindex.db.base import RowBatch  # noqa: F401  (re-exported for type hints)
from vindex.exceptions import RuleError
from vindex.models import ColumnInfo, RuleMatch
from vindex.rules.base import AbstractRuleEngine, CompiledRule


class YaraCompiledRule(CompiledRule):
    """A compiled YARA rule set."""

    def __init__(self, rule_id: str, source_path: str, compiled: Any) -> None:
        self._rule_id = rule_id
        self._source_path = source_path
        self._compiled = compiled

    @property
    def rule_id(self) -> str:
        return self._rule_id

    @property
    def rule_type(self) -> str:
        return "YARA"

    @property
    def source_path(self) -> str:
        return self._source_path

    def match(self, data: bytes) -> list[Any]:
        """Run YARA matching on raw bytes. Returns raw YARA match objects."""

        try:
            return self._compiled.match(data=data)  # type: ignore[attr-defined]
        except Exception as exc:  # pragma: no cover - yara-specific
            raise RuleError(f"YARA match failed for {self._rule_id}: {exc}") from exc


class YaraEngine(AbstractRuleEngine):
    """Compiles YARA rules and scans BLOB/TEXT/BINARY columns."""

    def __init__(self, max_blob_size: int = 67_108_864, chunk_size: int = 1_048_576) -> None:
        self.max_blob_size = max_blob_size
        self.chunk_size = chunk_size

    # -- AbstractRuleEngine -------------------------------------------------

    def compile(self, rule_source: Any) -> CompiledRule:
        """Compile a YARA source file into a :class:`YaraCompiledRule`."""

        try:
            import yara  # type: ignore
        except ImportError as exc:  # pragma: no cover - optional dependency
            raise RuleError(
                "yara-python is not installed. Install it with `pip install yara-python`."
            ) from exc

        source_path = str(rule_source)
        try:
            compiled = yara.compile(filepath=source_path)
        except Exception as exc:  # pragma: no cover - yara-specific
            raise RuleError(f"Failed to compile YARA rule {source_path}: {exc}") from exc

        rule_id = f"yara:{source_path}"
        return YaraCompiledRule(rule_id=rule_id, source_path=source_path, compiled=compiled)

    async def scan_batch(
        self, batch: RowBatch, compiled: CompiledRule
    ) -> list[RuleMatch]:
        """Scan a row batch with a compiled YARA rule."""

        if not isinstance(compiled, YaraCompiledRule):
            raise RuleError("YaraEngine received a non-YARA compiled rule")

        matches: list[RuleMatch] = []
        yara_rule: YaraCompiledRule = compiled

        for index, row in enumerate(batch.rows):
            for column, value in row.items():
                if value is None:
                    continue
                data = self._to_bytes(value)
                if data is None:
                    continue
                if len(data) > self.max_blob_size and self.max_blob_size > 0:
                    continue  # skip oversized blobs
                try:
                    yara_matches = yara_rule.match(data)
                except RuleError:
                    continue
                for ym in yara_matches:
                    matches.append(
                        RuleMatch(
                            rule_id=yara_rule.rule_id,
                            rule_type="YARA",
                            rule_name=getattr(ym, "rule", "unknown"),
                            severity="MEDIUM",
                            tags=list(getattr(ym, "tags", []) or []),
                            meta={"source": yara_rule.source_path, "column": column},
                            matched_data={column: _truncate(value)},
                            row_pk=batch.pk_values[index] if batch.pk_values else row.get("id"),
                            row_index=index,
                            table=batch.table,
                        )
                    )
        return matches

    def get_applicable_columns(self, columns: list[ColumnInfo]) -> list[str]:
        """YARA applies to BINARY, TEXT, and JSON columns."""

        applicable = {"BINARY", "TEXT", "JSON"}
        return [c.name for c in columns if c.generic_type in applicable]

    # -- helpers ------------------------------------------------------------

    @staticmethod
    def _to_bytes(value: Any) -> bytes | None:
        if isinstance(value, bytes):
            return value
        if isinstance(value, str):
            return value.encode("utf-8", errors="ignore")
        if isinstance(value, bytearray):
            return bytes(value)
        return None

    @staticmethod
    def _chunked(data: bytes, size: int) -> list[bytes]:
        return [data[i : i + size] for i in range(0, len(data), size)]


def _truncate(value: Any, max_len: int = 200) -> Any:
    if isinstance(value, str) and len(value) > max_len:
        return value[:max_len] + "..."
    if isinstance(value, bytes) and len(value) > max_len:
        return value[:max_len] + b"..."
    return value
