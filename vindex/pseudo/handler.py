"""Output-handler wrapper that pseudonymizes matches before delegating.

The wrapper is transparent: it forwards ``write_result`` and ``finalize`` to the
wrapped handler unchanged and only transforms the ``RuleMatch`` passed to
``write_match`` / ``write_match_async``. ``finalize`` ordering is preserved
because the scanner finalizes handlers in list order and the wrapper simply
delegates.

Only the wrapper's own copy of a match is pseudonymized (the
:class:`~vindex.pseudo.Pseudonymizer` deep-copies), so a clear handler and a
pseudonymized handler can be fed from the same original match without
cross-contaminating each other.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from vindex.models import RuleMatch, ScanResult
from vindex.output.base import AbstractOutputHandler

if TYPE_CHECKING:  # pragma: no cover - typing only
    from vindex.pseudo import Pseudonymizer

__all__ = ["PseudonymizingHandler"]

_DEFAULT_FIELDS = frozenset({"matched_data", "row_data", "row_pk", "table"})


class PseudonymizingHandler(AbstractOutputHandler):
    """Wrap any output handler and pseudonymize each match before writing."""

    def __init__(
        self,
        wrapped: AbstractOutputHandler,
        pseudonymizer: Pseudonymizer,
        fields: set[str] | frozenset[str] = _DEFAULT_FIELDS,
    ) -> None:
        self.wrapped = wrapped
        self.pseudonymizer = pseudonymizer
        self.fields = set(fields)

    def _prepare(self, match: RuleMatch) -> RuleMatch:
        safe = self.pseudonymizer.pseudonymize_match(match, self.fields)
        # ``pseudonymize_match`` returns a copy, so mutating meta is safe and
        # never touches the caller's original match.
        safe.meta["_pseudonymized"] = True
        return safe

    def write_match(self, match: RuleMatch) -> None:
        self.wrapped.write_match(self._prepare(match))

    def write_match_async(self, match: RuleMatch) -> None:
        safe = self._prepare(match)
        async_write = getattr(self.wrapped, "write_match_async", None)
        if async_write is not None:
            async_write(safe)
        else:
            self.wrapped.write_match(safe)

    def write_result(self, result: ScanResult) -> None:
        self.wrapped.write_result(result)

    def finalize(self) -> None:
        self.wrapped.finalize()