"""Abstract output handler interface."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from vindex.models import RuleMatch, ScanResult


class AbstractOutputHandler(ABC):
    """Base class for all output handlers."""

    @abstractmethod
    def write_match(self, match: RuleMatch) -> None: ...

    @abstractmethod
    def write_result(self, result: ScanResult) -> None: ...

    @abstractmethod
    def finalize(self) -> None: ...
