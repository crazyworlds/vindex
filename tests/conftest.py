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
