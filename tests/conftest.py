"""Pytest configuration and shared fixtures."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest


@pytest.fixture
def temp_dir():
    """Provide a temporary directory path."""

    with tempfile.TemporaryDirectory() as td:
        yield Path(td)


@pytest.fixture(autouse=True)
def isolate_default_output_db(tmp_path, monkeypatch):
    """Never let tests write checkpoints into the user's output database."""

    monkeypatch.setattr(
        "vindex.checkpoint.store.DEFAULT_DB_PATH",
        str(tmp_path / "vindex_output.sqlite"),
    )
