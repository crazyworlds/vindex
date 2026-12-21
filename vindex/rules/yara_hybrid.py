"""Hybrid YARA engine: YARA-X first, yara-python for what it cannot compile.

YARA-X is faster but stricter than legacy YARA, so a rule corpus can contain
files that only the legacy engine accepts. This engine compiles the whole set
with YARA-X, then sends the rejected files to yara-python, and dispatches each
scan to the engine that produced the compiled rule. That keeps YARA-X as an
addition rather than a replacement: no rule is lost, and the majority of the
corpus gets the faster engine.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from vindex.models import ColumnInfo, RuleMatch
from vindex.rules.base import AbstractRuleEngine, CompiledRule
from vindex.rules.yara_engine import YaraEngine
from vindex.rules.yara_x_engine import YaraXCompiledRule, YaraXEngine


class HybridYaraEngine(AbstractRuleEngine):
    """Run YARA-X, falling back to yara-python for unsupported rule files."""

    #: Short name shown in the rule-loading summary.
    label = "hybrid"

    def __init__(self, primary: YaraXEngine, fallback: YaraEngine) -> None:
        self.primary = primary
        self.fallback = fallback
        #: Number of rule files that only yara-python could compile, for reporting.
        self.fallback_files: int = 0
        #: Paths of the rules compiled by yara-python, for startup diagnostics.
        self.fallback_paths: list[str] = []

    # -- AbstractRuleEngine -------------------------------------------------

    def compile(
        self, rule_source: Any, source_label: str | None = None
    ) -> CompiledRule:
        try:
            return self.primary.compile(rule_source, source_label=source_label)
        except Exception:
            return self.fallback.compile(rule_source, source_label=source_label)

    def compile_many(
        self,
        rule_sources: list[Any],
        on_error: Any | None = None,
        cache_dir: str | Path | None = None,
    ) -> list[CompiledRule]:
        """Compile with YARA-X, then retry rejected files with yara-python."""

        paths = [str(path) for path in rule_sources]
        self.fallback_paths = []
        if not paths:
            return []

        rejected: list[str] = []

        def _capture(path: Any, exc: Exception) -> None:
            # A YARA-X rejection is not a final skip: the file is retried with
            # yara-python below. Only failures from both engines are reported.
            rejected.append(str(path))

        try:
            compiled = self.primary.compile_many(
                rule_sources, on_error=_capture, cache_dir=cache_dir
            )
        except Exception as exc:
            # YARA-X unavailable at runtime or failed as a whole: keep the scan
            # working with the legacy engine instead of losing every rule.
            if on_error is not None:
                on_error("<yara-x>", exc)
            compiled = []
            rejected = list(paths)

        rejected_set = set(rejected)
        # No compiled set and no per-file rejection means YARA-X failed silently
        # on the bundle: retry the whole corpus with yara-python.
        if not compiled and not rejected_set:
            rejected_set = set(paths)

        remaining = [path for path in rule_sources if str(path) in rejected_set]
        self.fallback_files = len(remaining)
        self.fallback_paths = [str(path) for path in remaining]
        if remaining:
            compiled = list(compiled)
            compiled.extend(
                self.fallback.compile_many(remaining, on_error=on_error, cache_dir=cache_dir)
            )
        return compiled

    async def scan_batch(
        self,
        batch: Any,
        compiled: CompiledRule,
        columns: list[str] | None = None,
    ) -> list[RuleMatch]:
        if isinstance(compiled, YaraXCompiledRule):
            return await self.primary.scan_batch(batch, compiled, columns=columns)
        result: list[RuleMatch] = await self.fallback.scan_batch(
            batch, compiled, columns=columns
        )
        return result

    def get_applicable_columns(self, columns: list[ColumnInfo]) -> list[str]:
        return self.primary.get_applicable_columns(columns)