"""CSV output handler: complete, streamed one-row-per-match output."""

from __future__ import annotations

import csv

from vindex.models import RuleMatch
from vindex.output.csv import CSVHandler


def _match(**kw) -> RuleMatch:
    base = dict(
        rule_id="r1",
        rule_type="PYTHON",
        rule_name="rule",
        severity="HIGH",
        table="t",
        row_pk=7,
    )
    base.update(kw)
    return RuleMatch(**base)


def test_csv_writes_header_and_rows(tmp_path):
    p = tmp_path / "f.csv"
    h = CSVHandler(str(p))
    h.write_match(
        _match(
            meta={"module": "files", "file": "/var/www/x.php", "sha256": "abc"},
            matched_data={"line": "eval($_GET[1])"},
        )
    )
    h.write_match(_match(row_pk=8, table="app_posts"))
    h.finalize()

    with p.open(newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 2
    assert rows[0]["severity"] == "HIGH"
    assert rows[0]["origin"] == "files"
    assert rows[0]["file"] == "/var/www/x.php"
    assert rows[0]["matched"].startswith("eval")
    assert rows[1]["origin"] == "db"
    assert rows[1]["pk"] == "8"


def test_csv_is_not_capped(tmp_path):
    """CSV is the complete record: unlike the HTML summary it never truncates."""
    p = tmp_path / "f.csv"
    h = CSVHandler(str(p))
    for i in range(2500):
        h.write_match(_match(row_pk=i))
    h.finalize()

    with p.open(newline="", encoding="utf-8") as fh:
        count = sum(1 for _ in csv.DictReader(fh))
    assert count == 2500


def test_csv_write_match_async_streams(tmp_path):
    p = tmp_path / "f.csv"
    h = CSVHandler(str(p))
    h.write_match_async(_match())
    h.finalize()
    with p.open(newline="", encoding="utf-8") as fh:
        assert len(list(csv.DictReader(fh))) == 1
