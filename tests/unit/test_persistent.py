"""Tests for the persistent rules/IOC install under ``~/.local/vindex``."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import typer

from vindex.config import VindexSettings
from vindex.persistent import (
    MARKER_FILE,
    component_status,
    ioc_dir,
    install_persistent,
    installed_at,
    is_fresh,
    mark_installed,
    persistent_root,
    sigma_dir,
    yara_dir,
)


def _settings(tmp_path: Path, persistent_dir: Path | None = None) -> VindexSettings:
    data: dict = {"update": {"feeds": [], "standard_sources": False}}
    if persistent_dir is not None:
        data["update"]["persistent_dir"] = str(persistent_dir)
    return VindexSettings.model_validate(data)


def _fake_yara(self, source_url=None, dest_dir="rules/external/yara"):
    dest = Path(dest_dir).expanduser()
    dest.mkdir(parents=True, exist_ok=True)
    (dest / "test.yar").write_text('rule test { condition: true }\n')
    return dest


def _fake_sigma(self, source_url=None, dest_dir="rules/external/sigma"):
    dest = Path(dest_dir).expanduser()
    dest.mkdir(parents=True, exist_ok=True)
    (dest / "test.yml").write_text("title: test\n")
    return dest


def _fake_update_feed(name, dest_dir, auth_key=None, timeout=60):
    dest = Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)
    path = dest / f"{name}.csv"
    path.write_text("indicator;type\n1.2.3.4;ip\n", encoding="utf-8")
    return path, 1


def test_persistent_root_expands_user(tmp_path):
    settings = _settings(tmp_path, persistent_dir=tmp_path / "vindex")
    root = persistent_root(settings)
    assert root == tmp_path / "vindex"
    assert not root.is_absolute() or root == tmp_path / "vindex"


def test_persistent_subdirs(tmp_path):
    settings = _settings(tmp_path, persistent_dir=tmp_path / "vindex")
    assert yara_dir(settings) == tmp_path / "vindex" / "rules" / "yara"
    assert sigma_dir(settings) == tmp_path / "vindex" / "rules" / "sigma"
    assert ioc_dir(settings) == tmp_path / "vindex" / "iocs"


def test_component_status_all_missing_when_absent(tmp_path):
    settings = _settings(tmp_path, persistent_dir=tmp_path / "vindex")
    status = component_status(settings)
    assert status == {"yara": "missing", "sigma": "missing", "iocs": "missing"}


def test_component_status_missing_when_no_content(tmp_path):
    settings = _settings(tmp_path, persistent_dir=tmp_path / "vindex")
    root = persistent_root(settings)
    mark_installed(root)  # fresh marker but no content
    status = component_status(settings)
    assert all(v == "missing" for v in status.values())


def test_component_status_ok_when_fresh(tmp_path, monkeypatch):
    settings = _settings(tmp_path, persistent_dir=tmp_path / "vindex")
    root = persistent_root(settings)
    mark_installed(root)
    yara_dir(settings).mkdir(parents=True, exist_ok=True)
    (yara_dir(settings) / "test.yar").write_text("rule x { condition: true }\n")
    sigma_dir(settings).mkdir(parents=True, exist_ok=True)
    (sigma_dir(settings) / "test.yml").write_text("title: x\n")
    ioc_dir(settings).mkdir(parents=True, exist_ok=True)
    (ioc_dir(settings) / "feed.csv").write_text("a;b\n", encoding="utf-8")

    status = component_status(settings)
    assert status == {"yara": "ok", "sigma": "ok", "iocs": "ok"}


def test_component_status_stale_when_marker_old(tmp_path):
    settings = _settings(tmp_path, persistent_dir=tmp_path / "vindex")
    root = persistent_root(settings)
    root.mkdir(parents=True, exist_ok=True)
    (yara_dir(settings)).mkdir(parents=True, exist_ok=True)
    (yara_dir(settings) / "test.yar").write_text("rule x { condition: true }\n")
    # Marker older than freshness_days (default 7).
    old = datetime.now(UTC) - timedelta(days=8)
    (root / MARKER_FILE).write_text(old.isoformat(), encoding="utf-8")

    status = component_status(settings)
    assert status["yara"] == "stale"
    assert status["sigma"] == "missing"  # no sigma content
    assert status["iocs"] == "missing"


def test_installed_at_roundtrip(tmp_path):
    root = tmp_path / "vindex"
    assert installed_at(root) is None
    mark_installed(root)
    stamp = installed_at(root)
    assert stamp is not None
    assert stamp.tzinfo is not None
    assert datetime.now(UTC) - stamp < timedelta(seconds=5)


def test_is_fresh_boundaries(tmp_path):
    root = tmp_path / "vindex"
    mark_installed(root)
    assert is_fresh(root, 7) is True
    # Bump the marker to 8 days ago.
    old = datetime.now(UTC) - timedelta(days=8)
    (root / MARKER_FILE).write_text(old.isoformat(), encoding="utf-8")
    assert is_fresh(root, 7) is False
    assert is_fresh(root, 30) is True


def test_install_persistent_base_and_feeds(tmp_path, monkeypatch):
    settings = _settings(tmp_path, persistent_dir=tmp_path / "vindex")
    monkeypatch.setattr("vindex.rules.updater.RuleUpdater.update_yara", _fake_yara)
    monkeypatch.setattr("vindex.rules.updater.RuleUpdater.update_sigma", _fake_sigma)
    monkeypatch.setattr("vindex.ioc.feeds.update_feed", _fake_update_feed)

    results = install_persistent(settings, only="all")

    # Feeds list is empty, so only yara + sigma are installed.
    assert len(results) == 2
    yara_result = results[0]
    sigma_result = results[1]
    assert yara_result.ok
    assert sigma_result.ok
    assert yara_result.path == yara_dir(settings)
    assert sigma_result.path == sigma_dir(settings)
    assert (yara_dir(settings) / "test.yar").exists()
    assert (sigma_dir(settings) / "test.yml").exists()

    # Marker written only on full success.
    stamp = installed_at(persistent_root(settings))
    assert stamp is not None


def test_install_persistent_feeds_only(tmp_path, monkeypatch):
    settings = _settings(
        tmp_path, persistent_dir=tmp_path / "vindex"
    )
    settings.update.feeds = ["feodo"]
    monkeypatch.setattr("vindex.rules.updater.RuleUpdater.update_yara", _fake_yara)
    monkeypatch.setattr("vindex.rules.updater.RuleUpdater.update_sigma", _fake_sigma)
    monkeypatch.setattr("vindex.persistent.update_feed", _fake_update_feed)

    results = install_persistent(settings, only="feeds")

    assert len(results) == 1
    assert results[0].ok
    assert results[0].name == "feodo"
    assert (ioc_dir(settings) / "feodo.csv").exists()
    assert installed_at(persistent_root(settings)) is not None


def test_install_persistent_failure_leaves_no_marker(tmp_path, monkeypatch):
    settings = _settings(tmp_path, persistent_dir=tmp_path / "vindex")

    def _boom_yara(self, source_url=None, dest_dir="rules/external/yara"):
        raise RuntimeError("down")

    monkeypatch.setattr("vindex.rules.updater.RuleUpdater.update_yara", _boom_yara)
    monkeypatch.setattr("vindex.rules.updater.RuleUpdater.update_sigma", _fake_sigma)

    results = install_persistent(settings, only="base")

    assert len(results) == 2
    assert not results[0].ok
    assert results[1].ok
    assert installed_at(persistent_root(settings)) is None


def test_scan_persistent_downloads_when_data_missing(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    from vindex.cli import app

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))

    target = tmp_path / "data.txt"
    target.write_text("hello\n")

    # Simula un download persistente riuscito prima della scansione.
    import vindex.cli as _cli

    called = {"flag": False}

    def _fake_install(settings, only="all", auth_key=None):
        called["flag"] = True
        root = persistent_root(settings)
        (root / "rules" / "yara").mkdir(parents=True, exist_ok=True)
        (root / "rules" / "yara" / "test.yar").write_text(
            "rule x { condition: true }\n"
        )
        (root / "rules" / "sigma").mkdir(parents=True, exist_ok=True)
        (root / "rules" / "sigma" / "test.yml").write_text("title: x\n")
        (root / "iocs").mkdir(parents=True, exist_ok=True)
        (root / "iocs" / "feed.csv").write_text("a;b\n", encoding="utf-8")
        mark_installed(root)
        return []

    monkeypatch.setattr(_cli, "install_persistent", _fake_install)

    result = CliRunner().invoke(
        app, ["scan", "--persistent", "--dry-run", "--files", str(target)]
    )
    assert called["flag"], "install_persistent should have been invoked"
    assert result.exit_code == 0, result.output
    assert "Modalità persistente" in result.output


def test_scan_persistent_proceeds_when_data_fresh(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    from vindex.cli import app
    from vindex.config import VindexSettings
    from vindex.persistent import mark_installed, persistent_root

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))

    settings = VindexSettings()  # persistent_dir default = ~/.local/vindex -> home
    root = persistent_root(settings)
    mark_installed(root)
    (root / "rules" / "yara").mkdir(parents=True, exist_ok=True)
    (root / "rules" / "yara" / "test.yar").write_text(
        "rule x { condition: true }\n"
    )
    (root / "rules" / "sigma").mkdir(parents=True, exist_ok=True)
    (root / "rules" / "sigma" / "test.yml").write_text("title: x\n")
    (root / "iocs").mkdir(parents=True, exist_ok=True)
    (root / "iocs" / "feed.csv").write_text("a;b\n", encoding="utf-8")

    target = tmp_path / "data.txt"
    target.write_text("hello\n")

    result = CliRunner().invoke(
        app, ["scan", "--persistent", "--dry-run", "--files", str(target)]
    )
    assert result.exit_code == 0, result.output
    assert "Modalità persistente" in result.output


def test_persistent_flag_defaults_to_true():
    from vindex.cli import app

    command = typer.main.get_command(app).commands["scan"]
    for param in command.params:
        if param.name == "persistent":
            assert param.default is True
            return
    raise AssertionError("option persistent not found")
