"""Generic finding suppression rules."""

from __future__ import annotations

from vindex.config import SuppressionRule, VindexSettings
from vindex.core.suppression import SuppressionIndex, build_suppression_index
from vindex.models import RuleMatch


def _match(
    *,
    name: str = "Active Directory Replication from Non Machine Account - DcSync Indicator",
    rule_id: str = "sigma:/rules/dcsync.yml",
    origin: str = "evtx",
    fields: dict | None = None,
    meta: dict | None = None,
) -> RuleMatch:
    return RuleMatch(
        rule_id=rule_id,
        rule_type="SIGMA_MEMORY",
        rule_name=name,
        severity="MEDIUM",
        origin=origin,
        meta=meta or {},
        matched_data={"fields": fields or {}},
    )


def test_rule_glob_and_field_equals_are_case_insensitive():
    index = SuppressionIndex(
        [
            SuppressionRule(
                rule="*dcsync*",
                field="SubjectUserName",
                equals="msol_abc123",
            )
        ]
    )
    assert index.suppresses(_match(fields={"SubjectUserName": "MSOL_abc123"})) is True
    assert index.suppresses(_match(fields={"SubjectUserName": "bob"})) is False


def test_origin_and_rule_name_suppression():
    index = SuppressionIndex(
        [SuppressionRule(rule="User Logoff Event", origin="evtx")]
    )
    assert index.suppresses(_match(name="User Logoff Event")) is True
    assert index.suppresses(_match(name="User Logoff Event", origin="logs")) is False


def test_value_predicates_contains_glob_regex_and_cidr():
    index = SuppressionIndex(
        [
            SuppressionRule(rule="*A*", field="Path", contains="Windows"),
            SuppressionRule(rule="*B*", field="Process", glob="*\\smss.exe"),
            SuppressionRule(rule="*C*", field="CommandLine", regex=r"whoami\s+/all"),
            SuppressionRule(rule="*D*", field="IpAddress", cidr="203.0.113.0/24"),
        ]
    )
    assert index.suppresses(
        _match(name="Rule A", fields={"Path": "C:\\Windows\\System32"})
    )
    assert index.suppresses(
        _match(name="Rule B", fields={"Process": "C:\\Windows\\System32\\smss.exe"})
    )
    assert index.suppresses(
        _match(name="Rule C", fields={"CommandLine": "cmd /c whoami /all"})
    )
    # CIDR matches any IPv4/IPv6 embedded in a text field (e.g. "CLIENT: 1.2.3.4").
    assert index.suppresses(
        _match(name="Rule D", fields={"IpAddress": "[CLIENT: 203.0.113.42]"})
    )
    assert index.suppresses(
        _match(name="Rule D", fields={"IpAddress": "198.51.100.42"})
    ) is False


def test_field_lookup_checks_matched_data_and_meta():
    index = SuppressionIndex(
        [SuppressionRule(rule="*", field="channel", equals="security")]
    )
    match = _match(name="Anything", fields={"Channel": "Security"})
    assert index.suppresses(match) is True

    meta_match = RuleMatch(
        rule_id="sigma:x",
        rule_type="SIGMA_MEMORY",
        rule_name="Anything",
        severity="LOW",
        meta={"channel": "Security"},
    )
    assert index.suppresses(meta_match) is True


def test_unsafe_or_invalid_rules_are_ignored():
    assert not SuppressionIndex([SuppressionRule(contains="foo")])
    assert not SuppressionIndex([SuppressionRule(field="Image")])
    assert not SuppressionIndex([SuppressionRule(rule="*", regex="[")])
    assert SuppressionIndex([SuppressionRule(origin="files")])


def test_build_suppression_index_from_settings():
    settings = VindexSettings.model_validate(
        {
            "suppress": [
                {
                    "rule": "*Sacrificial Process*",
                    "field": "Image",
                    "equals": "C:\\Windows\\System32\\smss.exe",
                    "reason": "boot process",
                }
            ]
        }
    )
    index = build_suppression_index(settings)
    assert index.suppresses(
        _match(
            name="Potential Executable Run Itself As Sacrificial Process",
            fields={"Image": "C:\\Windows\\System32\\smss.exe"},
        )
    )
