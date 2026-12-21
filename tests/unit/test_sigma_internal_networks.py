"""Internal network context for Sigma local-IP filter selections."""

from __future__ import annotations

from vindex.config import VindexSettings, effective_internal_networks
from vindex.rules.sigma_engine import SigmaEngine


def _cidr_filter_rule() -> dict:
    return {
        "title": "Failed logon from public IP",
        "detection": {
            "selection": {"EventID": 4625},
            "filter_main_local_ranges": {
                "IpAddress|cidr": [
                    "10.0.0.0/8",
                    "172.16.0.0/12",
                    "192.168.0.0/16",
                ]
            },
            "condition": "selection and not 1 of filter_main_*",
        },
    }


def _prefix_filter_rule() -> dict:
    return {
        "title": "MSSQL failed logon from external network",
        "detection": {
            "selection": {"EventID": 18456},
            "filter_main_local_ips": {
                "Data|contains": ["CLIENT: 10.", "CLIENT: <local machine>"]
            },
            "condition": "selection and not 1 of filter_main_*",
        },
    }


def test_cidr_filter_uses_configured_internal_networks():
    row = {"EventID": "4625", "IpAddress": "203.0.113.10"}

    without = SigmaEngine(mode="memory")
    assert without.evaluate(without.compile(_cidr_filter_rule()), row) is True

    with_internal = SigmaEngine(
        mode="memory", internal_networks=["203.0.113.0/24"]
    )
    assert with_internal.evaluate(with_internal.compile(_cidr_filter_rule()), row) is False


def test_contains_prefix_filter_uses_configured_internal_networks():
    row = {
        "EventID": "18456",
        "Data": "<string> [CLIENT: 203.0.113.10]</string>",
    }

    without = SigmaEngine(mode="memory")
    assert without.evaluate(without.compile(_prefix_filter_rule()), row) is True

    with_internal = SigmaEngine(
        mode="memory", internal_networks=["203.0.113.0/24"]
    )
    assert with_internal.evaluate(with_internal.compile(_prefix_filter_rule()), row) is False


def test_non_filter_selection_is_not_augmented():
    rule = {
        "title": "selection only",
        "detection": {"selection": {"IpAddress|cidr": "10.0.0.0/8"}},
    }
    engine = SigmaEngine(mode="memory", internal_networks=["203.0.113.0/24"])
    compiled = engine.compile(rule)
    assert engine.evaluate(compiled, {"IpAddress": "203.0.113.10"}) is False
    assert engine.evaluate(compiled, {"IpAddress": "10.1.2.3"}) is True


def test_internal_network_values_are_validated():
    engine = SigmaEngine(
        mode="memory", internal_networks=["203.0.113.0/24", "not-a-cidr"]
    )
    compiled = engine.compile(_cidr_filter_rule())
    assert engine.evaluate(compiled, {"EventID": "4625", "IpAddress": "203.0.113.10"}) is False


def test_effective_internal_networks_merges_legacy_setting():
    settings = VindexSettings.model_validate(
        {
            "network": {"internal": ["203.0.113.0/24", "198.51.100.0/24"]},
            "exports": {"internal": ["198.51.100.0/24", "192.0.2.0/24"]},
        }
    )
    assert effective_internal_networks(settings) == [
        "203.0.113.0/24",
        "198.51.100.0/24",
        "192.0.2.0/24",
    ]
