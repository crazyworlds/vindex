"""Regression tests: CLI options must not override configured values by default."""

from __future__ import annotations

import typer

from vindex.cli import app


def _scan_command():
    return typer.main.get_command(app).commands["scan"]


def _default(name: str):
    for param in _scan_command().params:
        if param.name == name:
            return param.default
    raise AssertionError(f"option {name} not found")


def test_batch_size_and_workers_default_to_none():
    # None means "keep whatever the config file says".
    assert _default("batch_size") is None
    assert _default("workers") is None


def test_resume_defaults_to_none():
    assert _default("resume") is None


def test_output_defaults_to_none():
    assert _default("output") is None


def test_quick_files_scan_drops_default_sql_module(tmp_path):
    """`scan --files` without a database must not require a DB connection."""
    from typer.testing import CliRunner

    target = tmp_path / "www"
    target.mkdir()
    result = CliRunner().invoke(app, ["scan", "--files", str(target), "--dry-run"])
    assert result.exit_code == 0, result.output
    assert "modules: files" in result.output
    assert "sql" not in result.output.split("modules:")[1].split("\n")[0]


def test_quick_logs_scan_drops_default_sql_module(tmp_path):
    from typer.testing import CliRunner

    log = tmp_path / "access.log"
    log.write_text("192.168.1.1 - - [01/Jan/2026:00:00:00 +0000] "
                   '"GET /a HTTP/1.1" 200 0 "-" "curl"\n')
    result = CliRunner().invoke(app, ["scan", "--logs", str(log), "--dry-run"])
    assert result.exit_code == 0, result.output
    assert "modules: logs" in result.output
    assert "sql" not in result.output.split("modules:")[1].split("\n")[0]


def test_internal_networks_can_be_passed_from_cli(tmp_path):
    from typer.testing import CliRunner

    target = tmp_path / "www"
    target.mkdir()
    result = CliRunner().invoke(
        app,
        [
            "scan",
            "--no-persistent",
            "--files",
            str(target),
            "--internal",
            "198.51.100.0/24,10.0.0.0/8",
            "--internal",
            "192.168.1.0/24",
            "--dry-run",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "internal networks: 198.51.100.0/24, 10.0.0.0/8, 192.168.1.0/24" in result.output
