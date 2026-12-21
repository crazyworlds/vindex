"""Reversible, semantic pseudonymization for AI-safe Vindex reports.

Detection always runs on real data; pseudonymization is an output-only step.
When enabled, file-based handlers emit a second, pseudonymized report
(``*.ai.*``) that is safe to submit to an LLM, while the clear report stays
available for internal DFIR use. A per-scan SQLite
:class:`~vindex.pseudo.store.MappingStore` records every replacement so
``vindex ai decode`` can restore originals from an LLM response.

Public surface:
"""

from __future__ import annotations

import copy
import hashlib
import importlib
from pathlib import Path
from typing import TYPE_CHECKING, Any

from vindex.models import RuleMatch
from vindex.pseudo.generators import Generators
from vindex.pseudo.handler import PseudonymizingHandler
from vindex.pseudo.registry import PseudonymizerFunc, TypeRegistry
from vindex.pseudo.store import MappingStore

if TYPE_CHECKING:  # pragma: no cover - typing only
    from vindex.config import PseudonymizationConfig

__all__ = [
    "TypeRegistry",
    "Generators",
    "MappingStore",
    "Pseudonymizer",
    "PseudonymizingHandler",
]


def _fallback_generator(name: str) -> PseudonymizerFunc:
    """Deterministic hash generator used when a custom generator cannot load."""

    def generate(original: str, counter: int) -> str:
        digest = hashlib.sha256(original.encode("utf-8")).hexdigest()[:12]
        return f"custom_{name}_{digest}"

    return generate


def _load_generator(import_path: str, name: str) -> PseudonymizerFunc | None:
    """Resolve ``"module:function"`` to a generator, or ``None`` on failure."""

    module_name, _, attr = import_path.partition(":")
    if not module_name or not attr:
        return None
    try:
        module = importlib.import_module(module_name)
        func = getattr(module, attr)
    except Exception:
        return None
    if not callable(func):
        return None
    return func  # type: ignore[return-value]


class Pseudonymizer:
    """Applies the registry, generators and mapping store to a :class:`RuleMatch`."""

    def __init__(
        self,
        scan_id: str,
        mapping_dir: Path | str | None,
        config: PseudonymizationConfig,
        *,
        db_path: Path | str | None = None,
    ) -> None:
        self.config = config
        self.registry = TypeRegistry()
        if db_path is not None:
            self.store = MappingStore(scan_id, db_path=db_path)
        else:
            self.store = MappingStore(scan_id, mapping_dir)
        self._preserve = frozenset(config.preserve_fields)
        self._register_custom_types()

    def _register_custom_types(self) -> None:
        for custom in self.config.custom_types:
            func = _load_generator(custom.generator, custom.name)
            if func is None:
                func = _fallback_generator(custom.name)
            # Custom types get a high priority (negative) so a user-defined,
            # unambiguous pattern (e.g. an employee id) wins over built-ins.
            self.registry.register(custom.pattern, custom.name, func, priority=-1)

    # -- match transformation ---------------------------------------------

    def pseudonymize_match(self, match: RuleMatch, fields: set[str]) -> RuleMatch:
        """Return a deep-copied match with the requested fields pseudonymized."""

        safe = copy.deepcopy(match)
        for field in fields:
            if field == "matched_data":
                safe.matched_data = self._replace_in_mapping(safe.matched_data)
            elif field == "row_data":
                row_data = safe.meta.get("row_data") if safe.meta else None
                if isinstance(row_data, dict):
                    safe.meta["row_data"] = self._replace_in_mapping(row_data)
            elif field == "row_pk":
                safe.row_pk = self._replace_pk(safe.row_pk, safe.table)
            elif field == "table":
                if safe.table:
                    safe.table = self.store.get_or_create("table", safe.table, Generators.table)
        return safe

    def _replace_in_mapping(self, data: dict[str, Any]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in data.items():
            if key in self._preserve:
                out[key] = value
            else:
                out[key] = self._replace_value(value)
        return out

    def _replace_value(self, value: Any) -> Any:
        if isinstance(value, str):
            return self._replace_in_text(value)
        if isinstance(value, dict):
            return {key: self._replace_value(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self._replace_value(item) for item in value]
        return value

    def _replace_pk(self, value: Any, table: str) -> Any:
        # Scope PK tokens per table so the same id in different tables does not
        # collapse to one token (preserves referential structure for the LLM).
        # A single "pk" category keeps the counter global (so tokens never
        # collide across tables) while the table-qualified key keeps each
        # (table, id) pair stable and distinct.
        def _key(item: Any) -> str:
            return f"{table}:{item}" if table else str(item)

        if isinstance(value, dict):
            return {
                key: self.store.get_or_create("pk", _key(item), Generators.pk)
                for key, item in value.items()
            }
        if value is None:
            return None
        return self.store.get_or_create("pk", _key(value), Generators.pk)

    def _replace_in_text(self, text: str) -> str:
        """Replace every registry match in ``text`` with a stable pseudonym."""

        matches = self.registry.find_all(text)
        if not matches:
            return text
        out: list[str] = []
        cursor = 0
        for found in matches:
            out.append(text[cursor : found.start])
            out.append(self.store.get_or_create(found.category, found.text, found.func))
            cursor = found.end
        out.append(text[cursor:])
        return "".join(out)

    def close(self) -> None:
        """Flush and close the mapping store."""

        self.store.close()