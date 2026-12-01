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
