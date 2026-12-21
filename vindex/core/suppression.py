"""Generic finding suppressions (client-specific allowlists/tuning).

Downloaded rule sets cannot know a client's legitimate service accounts,
NAT ranges or boot processes. This module implements the generic matcher
behind the ``suppress`` configuration block: every configured selector must
match a :class:`~vindex.models.RuleMatch` before it is omitted from output.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any

from vindex.config import SuppressionRule
from vindex.models import RuleMatch

_IPV4_TOKEN = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
_IPV6_TOKEN = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")


def _extract_ips(text: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for pattern in (_IPV4_TOKEN, _IPV6_TOKEN):
        for match in pattern.finditer(text):
            try:
                addresses.append(ipaddress.ip_address(match.group(0)))
            except ValueError:
                continue
    return addresses


@dataclass
class _CompiledRule:
    rule: str | None
    origin: str | None
    field: str | None
    equals: str | None
    contains: str | None
    glob: str | None
    regex: re.Pattern[str] | None
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = field(
        default_factory=list
    )
    has_value_predicate: bool = False


class SuppressionIndex:
    """Evaluate the configured suppression rules against findings."""

    def __init__(self, rules: list[SuppressionRule] | None = None) -> None:
        self._rules: list[_CompiledRule] = []
        for rule in rules or []:
            compiled_regex = None
            if rule.regex:
                try:
                    compiled_regex = re.compile(rule.regex, re.IGNORECASE)
                except re.error:
                    continue
            networks: list[
                ipaddress.IPv4Network | ipaddress.IPv6Network
            ] = []
            if rule.cidr:
                try:
                    networks = [ipaddress.ip_network(rule.cidr, strict=False)]
                except ValueError:
                    continue
            has_value_predicate = any(
                value is not None
                for value in (
                    rule.equals,
                    rule.contains,
                    rule.glob,
                    rule.regex,
                    rule.cidr,
                )
            )
            if not (rule.rule or rule.origin or rule.field):
                continue
            if has_value_predicate and not rule.field:
                # A value predicate with no field would suppress every finding
                # matching the rule/origin selectors alone: reject the rule.
                continue
            if rule.field and not has_value_predicate:
                # A bare field name would suppress every finding carrying it;
                # require at least an origin/rule selector in that case.
                if not (rule.rule or rule.origin):
                    continue
            self._rules.append(
                _CompiledRule(
                    rule=rule.rule,
                    origin=rule.origin,
                    field=rule.field,
                    equals=rule.equals,
                    contains=rule.contains,
                    glob=rule.glob,
                    regex=compiled_regex,
                    networks=networks,
                    has_value_predicate=has_value_predicate,
                )
            )

    def __bool__(self) -> bool:
        return bool(self._rules)

    def suppresses(self, match: RuleMatch) -> bool:
        return any(self._matches(match, rule) for rule in self._rules)

    @staticmethod
    def _field_values(match: RuleMatch, field_name: str) -> list[str]:
        values: list[str] = []
        sources: list[Any] = []
        if isinstance(match.matched_data, dict):
            fields = match.matched_data.get("fields")
            if isinstance(fields, dict):
                sources.append(fields)
            sources.append(match.matched_data)
        if isinstance(match.meta, dict):
            sources.append(match.meta)
        lowered = field_name.lower()
        for source in sources:
            for key, value in source.items():
                if str(key).lower() != lowered or value is None:
                    continue
                if isinstance(value, (list, tuple)):
                    values.extend(str(item) for item in value if item is not None)
                else:
                    values.append(str(value))
        return values

    @staticmethod
    def _value_matches(value: str, rule: _CompiledRule) -> bool:
        text = value.strip()
        if rule.equals is not None and text.lower() != rule.equals.strip().lower():
            return False
        if rule.contains is not None and rule.contains.lower() not in text.lower():
            return False
        if rule.glob is not None and not fnmatch.fnmatchcase(
            text.lower(), rule.glob.lower()
        ):
            return False
        if rule.regex is not None and rule.regex.search(text) is None:
            return False
        if rule.networks:
            addresses = _extract_ips(text)
            if not addresses:
                try:
                    addresses = [ipaddress.ip_address(text)]
                except ValueError:
                    return False
            if not any(
                address in network
                for address in addresses
                for network in rule.networks
            ):
                return False
        return True

    def _matches(self, match: RuleMatch, rule: _CompiledRule) -> bool:
        if rule.origin and match.origin.lower() != rule.origin.strip().lower():
            return False
        if rule.rule:
            pattern = rule.rule.strip().lower()
            if not (
                fnmatch.fnmatchcase(match.rule_name.lower(), pattern)
                or fnmatch.fnmatchcase(match.rule_id.lower(), pattern)
            ):
                return False
        if rule.field:
            values = self._field_values(match, rule.field)
            if not values:
                return False
            if rule.has_value_predicate:
                return any(self._value_matches(value, rule) for value in values)
            return any(value.strip() for value in values)
        return True


def build_suppression_index(settings: Any) -> SuppressionIndex:
    """Build the index from ``settings.suppress``."""

    return SuppressionIndex(getattr(settings, "suppress", None) or [])
