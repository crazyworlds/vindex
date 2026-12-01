"""Unit tests for the SARIF output handler."""

from __future__ import annotations

import json
from pathlib import Path

from vindex.models import RuleMatch
from vindex.output.sarif import SARIFHandler


def test_write_and_finalize(tmp_path):
    p = tmp_path / "out.sarif"
    handler = SARIFHandler(str(p))

    m = RuleMatch(
        rule_id="sigma:1",
        rule_type="SIGMA_MEMORY",
        rule_name="Suspicious Process",
        severity="HIGH",
        tags=["attack.t1059"],
        matched_data={"cmd": "powershell"},
        row_pk=9,
        table="processes",
    )
    handler.write_match(m)
    handler.finalize()

    data = json.loads(p.read_text(encoding="utf-8"))
    assert data["version"] == "2.1.0"
    run = data["runs"][0]
    assert run["tool"]["driver"]["name"] == "vindex"
    assert len(run["results"]) == 1
    assert run["results"][0]["ruleId"] == "sigma:1"
    assert run["results"][0]["level"] == "error"
