"""Unit tests for the automatic scan-engine fingerprint."""

from __future__ import annotations

import pytest

from vindex.core import engine_version


@pytest.fixture(autouse=True)
def _clear_engine_cache():
    engine_version.clear_engine_version_cache()
    yield
    engine_version.clear_engine_version_cache()


def test_engine_version_is_stable_sha256():
    first = engine_version.compute_engine_version()
    second = engine_version.compute_engine_version()
    assert first == second
    assert len(first) == 64
    int(first, 16)


def test_engine_version_changes_with_cache_payload_version(monkeypatch):
    base = engine_version.compute_engine_version()
    monkeypatch.setattr(
        engine_version, "CACHE_PAYLOAD_VERSION", engine_version.CACHE_PAYLOAD_VERSION + 1
    )
    engine_version.clear_engine_version_cache()
    changed = engine_version.compute_engine_version()
    assert changed != base


def test_engine_version_changes_with_engine_sources(tmp_path, monkeypatch):
    root = tmp_path / "vindex"
    (root / "core").mkdir(parents=True)
    (root / "core" / "scanner.py").write_text("engine = 1\n", encoding="utf-8")
    (root / "models.py").write_text("class M: pass\n", encoding="utf-8")

    first = engine_version.engine_fingerprint(root)
    (root / "core" / "scanner.py").write_text("engine = 2\n", encoding="utf-8")
    second = engine_version.engine_fingerprint(root)
    assert first != second

    # Non-engine files are not part of the fingerprint.
    (root / "cli.py").write_text("print('changed')\n", encoding="utf-8")
    assert engine_version.engine_fingerprint(root) == second


def test_engine_version_is_independent_of_app_version():
    from vindex.branding import __version__

    assert engine_version.compute_engine_version() != __version__
