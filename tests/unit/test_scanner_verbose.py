"""Per-rule skip messages are only shown with --verbose."""

from __future__ import annotations

from vindex.config import VindexSettings
from vindex.core.scanner import Scanner


def test_skip_rule_is_quiet_unless_verbose(capsys):
    scanner = Scanner(VindexSettings(), use_cache=False)

    scanner._skip_rule("bad.yar", Exception("undefined identifier"))
    assert capsys.readouterr().err == ""

    scanner.verbose = True
    scanner._skip_rule("bad.yar", Exception("undefined identifier"))
    assert "skipping rule bad.yar" in capsys.readouterr().err
