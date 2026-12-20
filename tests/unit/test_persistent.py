"""Tests for the persistent rules/IOC install under ``~/.local/vindex``."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import typer

from vindex.config import VindexSettings
from vindex.persistent import (
    MARKER_FILE,
    component_status,
    hayabusa_dir,
    install_internal,
    install_persistent,
    installed_at,
    ioc_dir,
    is_fresh,
    mark_installed,
    persistent_root,
    remap_internal_paths,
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


def _fake_hayabusa(self, source_url=None, dest_dir="rules/external/hayabusa"):
    dest = Path(dest_dir).expanduser()
    (dest / "sigma" / "builtin").mkdir(parents=True, exist_ok=True)
    (dest / "sigma" / "builtin" / "test_hayabusa.yml").write_text("title: hayabusa\n")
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
    assert status == {
        "yara": "missing",
        "sigma": "missing",
        "hayabusa": "missing",
        "iocs": "missing",
        "internal": "missing",
    }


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
    hayabusa_dir(settings).mkdir(parents=True, exist_ok=True)
    (hayabusa_dir(settings) / "test.yml").write_text("title: h\n")
    ioc_dir(settings).mkdir(parents=True, exist_ok=True)
    (ioc_dir(settings) / "feed.csv").write_text("a;b\n", encoding="utf-8")
    internal = root / "internal"
    internal.mkdir(parents=True, exist_ok=True)
    (internal / "rule.yar").write_text("rule y { condition: true }\n")

    status = component_status(settings)
    assert status == {
        "yara": "ok",
        "sigma": "ok",
        "hayabusa": "ok",
        "iocs": "ok",
        "internal": "ok",
    }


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
    assert status["internal"] == "missing"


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
    monkeypatch.setattr(
        "vindex.rules.updater.RuleUpdater.update_hayabusa", _fake_hayabusa
    )
    monkeypatch.setattr("vindex.updater.update_feed", _fake_update_feed)

    results = install_persistent(settings, only="all")

    # Feeds list is empty and standard sources are disabled, so only
    # yara + sigma + hayabusa + the bundled internal rules are installed.
    names = [r.name for r in results]
    assert names == ["yara-base", "sigma-base", "hayabusa-base", "internal"]
    yara_result = results[0]
    sigma_result = results[1]
    hayabusa_result = results[2]
    assert yara_result.ok
    assert sigma_result.ok
    assert hayabusa_result.ok
    assert yara_result.path == yara_dir(settings)
    assert sigma_result.path == sigma_dir(settings)
    assert hayabusa_result.path == hayabusa_dir(settings)
    assert (yara_dir(settings) / "test.yar").exists()
    assert (sigma_dir(settings) / "test.yml").exists()
    assert (hayabusa_dir(settings) / "sigma/builtin/test_hayabusa.yml").exists()

    # Internal bundle is copied into the persistent root.
    internal = persistent_root(settings) / "internal"
    assert internal.is_dir()
    assert any(internal.rglob("*.yar"))
    assert results[3].ok
    assert results[3].count > 0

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
    monkeypatch.setattr("vindex.updater.update_feed", _fake_update_feed)

    results = install_persistent(settings, only="feeds")

    assert results[0].name == "feodo"
    assert results[0].ok
    assert (ioc_dir(settings) / "feodo.csv").exists()
    assert any(r.name == "internal" and r.ok for r in results)
    assert installed_at(persistent_root(settings)) is not None


def test_install_persistent_failure_leaves_no_marker(tmp_path, monkeypatch):
    settings = _settings(tmp_path, persistent_dir=tmp_path / "vindex")

    def _boom_yara(self, source_url=None, dest_dir="rules/external/yara"):
        raise RuntimeError("down")

    monkeypatch.setattr("vindex.rules.updater.RuleUpdater.update_yara", _boom_yara)
    monkeypatch.setattr("vindex.rules.updater.RuleUpdater.update_sigma", _fake_sigma)
    monkeypatch.setattr(
        "vindex.rules.updater.RuleUpdater.update_hayabusa", _fake_hayabusa
    )

    results = install_persistent(settings, only="base")

    by_name = {r.name: r for r in results}
    assert not by_name["yara-base"].ok
    assert by_name["sigma-base"].ok
    assert by_name["internal"].ok
    assert installed_at(persistent_root(settings)) is None


def test_scan_persistent_uses_local_paths_when_data_missing(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    from vindex.cli import app

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))  # Windows

    target = tmp_path / "data.txt"
    target.write_text("hello\n")

    # install_persistent non deve mai essere invocato durante lo scan.
    import vindex.cli as _cli

    called = {"flag": False}

    def _fake_install(settings, only="all", auth_key=None):
        called["flag"] = True
        return []

    monkeypatch.setattr(_cli, "install_persistent", _fake_install)
    monkeypatch.setattr(_cli, "_interactive_terminal", lambda: False)

    result = CliRunner().invoke(
        app, ["scan", "--persistent", "--dry-run", "--files", str(target)]
    )
    output = re.sub(r"\s+", "", result.output)
    assert not called["flag"], "install_persistent must not be invoked by scan"
    assert result.exit_code == 0, result.output
    assert "Datipersistentinondisponibili" in output
    assert "vindexupdate" in output
    assert "Modalitàpersistente" in output


def test_scan_persistent_prompts_and_installs_when_confirmed(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    import vindex.cli as _cli
    from vindex.cli import app

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))  # Windows

    calls = []

    def _fake_install(settings, only="all", auth_key=None):
        calls.append(only)
        root = persistent_root(settings)
        (root / "rules" / "yara").mkdir(parents=True, exist_ok=True)
        (root / "rules" / "yara" / "test.yar").write_text("rule x { condition: true }\n")
        (root / "rules" / "sigma").mkdir(parents=True, exist_ok=True)
        (root / "rules" / "sigma" / "test.yml").write_text("title: x\n")
        (root / "iocs").mkdir(parents=True, exist_ok=True)
        (root / "iocs" / "feed.csv").write_text("a;b\n", encoding="utf-8")
        (root / "internal").mkdir(parents=True, exist_ok=True)
        (root / "internal" / "rule.yar").write_text("rule y { condition: true }\n")
        mark_installed(root)
        return []

    monkeypatch.setattr(_cli, "install_persistent", _fake_install)
    monkeypatch.setattr(_cli, "_interactive_terminal", lambda: True)
    monkeypatch.setattr(_cli.typer, "confirm", lambda *a, **k: True)

    target = tmp_path / "data.txt"
    target.write_text("hello\n")

    result = CliRunner().invoke(
        app, ["scan", "--persistent", "--dry-run", "--files", str(target)]
    )
    assert result.exit_code == 0, result.output
    assert calls == ["all"]
    assert "Download delle regole" in result.output


def test_scan_persistent_prompt_declined_keeps_local_paths(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    import vindex.cli as _cli
    from vindex.cli import app

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))  # Windows

    called = {"n": 0}

    def _fake_install(settings, only="all", auth_key=None):
        called["n"] += 1
        return []

    monkeypatch.setattr(_cli, "install_persistent", _fake_install)
    monkeypatch.setattr(_cli, "_interactive_terminal", lambda: True)
    monkeypatch.setattr(_cli.typer, "confirm", lambda *a, **k: False)

    target = tmp_path / "data.txt"
    target.write_text("hello\n")

    result = CliRunner().invoke(
        app, ["scan", "--persistent", "--dry-run", "--files", str(target)]
    )
    assert result.exit_code == 0, result.output
    assert called["n"] == 0
    assert "Dati persistenti non disponibili" in result.output


def test_scan_persistent_proceeds_when_data_fresh(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    from vindex.cli import app
    from vindex.config import VindexSettings
    from vindex.persistent import mark_installed, persistent_root

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))  # Windows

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


def test_install_internal_copies_bundle(tmp_path):
    settings = _settings(tmp_path, persistent_dir=tmp_path / "vindex")
    result = install_internal(settings)
    assert result.ok
    internal = persistent_root(settings) / "internal"
    assert internal.is_dir()
    assert any(internal.rglob("*.yar"))
    assert result.count > 0
    # Marker is only written by full installs, not by internal copy alone.
    assert installed_at(persistent_root(settings)) is None


def test_remap_internal_paths(tmp_path):
    from vindex.config import INTERNAL_RULES_ROOT

    settings = _settings(tmp_path, persistent_dir=tmp_path / "vindex")
    # Without the persistent internal dir, paths are left untouched.
    package_yara = str(INTERNAL_RULES_ROOT / "yara")
    assert remap_internal_paths([package_yara], settings) == [package_yara]

    install_internal(settings)
    remapped = remap_internal_paths(
        [package_yara, "rules/internal/joomla", "rules/external/yara"], settings
    )
    def norm(s: str) -> str:
        return s.replace("\\", "/")

    assert norm(remapped[0]).endswith("/internal/yara")
    assert norm(remapped[1]).endswith("/internal/joomla")
    assert remapped[2] == "rules/external/yara"


def test_persistent_mode_adds_sigma_dirs_to_logs(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    import vindex.cli as cli
    from vindex.config import VindexSettings
    from vindex.persistent import mark_installed

    root = tmp_path / "vindex"
    settings = VindexSettings.model_validate(
        {
            "update": {
                "persistent_dir": str(root),
                "feeds": [],
                "standard_sources": False,
            },
            "scan": {"modules": ["logs"]},
            "logs": {
                "paths": [str(tmp_path)],
                "sigma_dirs": [
                    "rules/external/sigma",
                    "rules/external/extra/sigma",
                    "rules/internal/web-logs",
                ],
            },
        }
    )
    mark_installed(root)
    sigma = root / "rules" / "sigma"
    sigma.mkdir(parents=True)
    (sigma / "base.yml").write_text("title: base\n", encoding="utf-8")
    extra_sigma = root / "rules" / "extra" / "sigma"
    extra_sigma.mkdir(parents=True)
    (extra_sigma / "extra.yml").write_text("title: extra\n", encoding="utf-8")
    internal_web = root / "internal" / "web-logs"
    internal_web.mkdir(parents=True)
    (internal_web / "web.yml").write_text("title: web\n", encoding="utf-8")
    hayabusa = root / "rules" / "hayabusa" / "sigma" / "builtin"
    hayabusa.mkdir(parents=True)
    (hayabusa / "evtx.yml").write_text("title: evtx\n", encoding="utf-8")

    captured: dict = {}

    class _FakeScanner:
        def __init__(self, settings, **_kwargs):
            captured["settings"] = settings

        async def close(self):
            return None

    monkeypatch.setattr(cli, "load_config", lambda _config: settings.model_copy(deep=True))
    monkeypatch.setattr(cli, "Scanner", _FakeScanner)
    monkeypatch.setattr(cli, "_interactive_terminal", lambda: False)
    result = CliRunner().invoke(
        cli.app,
        ["scan", "--persistent", "--dry-run", "--logs", str(tmp_path)],
    )
    assert result.exit_code == 0, result.output
    dirs = captured["settings"].logs.sigma_dirs
    assert str(sigma) in dirs
    assert str(extra_sigma) in dirs
    assert str(internal_web) in dirs
    assert str(root / "rules" / "hayabusa") in captured["settings"].evtx.hayabusa_dirs


def test_update_persistent_flag_defaults_to_true():
    from vindex.cli import app

    command = typer.main.get_command(app).commands["update"]
    for param in command.params:
        if param.name == "persistent":
            assert param.default is True
            return
    raise AssertionError("option persistent not found")
