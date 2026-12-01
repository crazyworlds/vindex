"""Sigma field -> database column mapping with auto-discovery and overrides."""

from __future__ import annotations

from typing import Any


class SigmaFieldMapper:
    """Maps Sigma rule field names to database columns.

    Auto-discovery guesses a direct column name match. Overrides allow explicit
    ``SigmaField: schema.table.column`` mappings from configuration.
    """

    def __init__(self, overrides: dict[str, str] | None = None, auto_discover: bool = True) -> None:
        self.overrides: dict[str, str] = dict(overrides or {})
        self.auto_discover = auto_discover

    def map_field(self, field: str, columns: list[str]) -> str | None:
        """Return the database column for a Sigma field, or None if unmapped."""

        if field in self.overrides:
            return self.overrides[field]
        if self.auto_discover:
            for column in columns:
                if column.lower() == field.lower():
                    return column
                # Also match on the last dotted segment (schema.table.col -> col)
                if column.lower().endswith("." + field.lower()):
                    return column
        return None

    def map_row(self, row: dict[str, Any], columns: list[str]) -> dict[str, Any]:
        """Rename row keys to Sigma field names where a mapping exists.

        Returns a new dict usable by in-memory Sigma evaluation.
        """
        mapped: dict[str, Any] = {}
        for column, value in row.items():
            field = self._reverse_lookup(column, columns)
            mapped[field or column] = value
        return mapped

    def _reverse_lookup(self, column: str, columns: list[str]) -> str | None:
        for field, mapped_column in self.overrides.items():
            if mapped_column == column:
                return field
        if self.auto_discover:
            for field in list(self.overrides.keys()) + [c for c in columns]:
                pass
        return None
