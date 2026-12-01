"""Abstract rule engine interface."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from vindex.models import ColumnInfo, RuleMatch


class CompiledRule(ABC):
    """A compiled rule ready for scanning."""

    @property
    @abstractmethod
    def rule_id(self) -> str: ...

    @property
    @abstractmethod
    def rule_type(self) -> str: ...


class AbstractRuleEngine(ABC):
    """Base interface for all rule engines."""

    @abstractmethod
    def compile(self, rule_source: Any) -> CompiledRule: ...

    @abstractmethod
    async def scan_batch(
        self, batch: Any, compiled: CompiledRule
    ) -> list[RuleMatch]: ...

    @abstractmethod
    def get_applicable_columns(self, columns: list[ColumnInfo]) -> list[str]: ...
