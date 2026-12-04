"""Regression: `vindex version` must print the version once, without the banner."""

from __future__ import annotations

from typer.testing import CliRunner

from vindex.branding import display_version
from vindex.cli import app


def test_version_command_prints_single_version_line():
    result = CliRunner().invoke(app, ["version"])
    assert result.exit_code == 0, result.output
    lines = [line for line in result.output.splitlines() if "Vindex" in line]
    assert len(lines) == 1, result.output
    assert f"v{display_version()}" in lines[0]


def test_global_version_flag_prints_single_version_line():
    result = CliRunner().invoke(app, ["--version"])
    assert result.exit_code == 0, result.output
    lines = [line for line in result.output.splitlines() if "Vindex" in line]
    assert len(lines) == 1, result.output
