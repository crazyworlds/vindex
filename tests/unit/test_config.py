"""Unit tests for configuration loading and env interpolation."""

from __future__ import annotations

from pathlib import Path

import pytest

from vindex.config import interpolate_env, load_config


def test_interpolate_simple(monkeypatch):
    monkeypatch.setenv("DB_PASSWORD", "s3cret")
    assert interpolate_env("${ENV:DB_PASSWORD}") == "s3cret"


def test_interpolate_nested_and_missing(monkeypatch):
    monkeypatch.delenv("MISSING_VAR", raising=False)
    data = {
        "a": "${ENV:MISSING_VAR}",
        "b": ["x", "${ENV:MISSING_VAR}"],
        "c": {"d": "${ENV:MISSING_VAR}"},
        "e": 5,
    }
    assert interpolate_env(data) == {"a": "", "b": ["x", ""], "c": {"d": ""}, "e": 5}


def test_load_config_from_yaml(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("DB_PASS", "hunter2")
    config_file = tmp_path / "config.yaml"
    # Build the paths as POSIX strings: inside a double-quoted YAML scalar a
    # Windows backslash starts an escape sequence (\U, \A, ...).
    base = tmp_path.as_posix()
    config_file.write_text(
        f"""
database:
  uri: "sqlite:///{base}/x.db"
  password: "${{ENV:DB_PASS}}"
scan:
  batch_size: 123
  tables: ["users"]
rules:
  sigma_mode: "memory"
output:
  handlers:
    - type: "jsonl"
      path: "{base}/out.jsonl"
""",
        encoding="utf-8",
    )
    settings = load_config(config_file)
    assert settings.scan.batch_size == 123
    assert settings.scan.tables == ["users"]
    assert settings.rules.sigma_mode == "memory"
    assert settings.database.password == "hunter2"
    assert settings.output.handlers[0].type == "jsonl"


def test_load_config_missing_file_raises(tmp_path: Path):
    with pytest.raises(FileNotFoundError):
        load_config(tmp_path / "nope.yaml")


def test_defaults_are_usable():
    settings = load_config(None)
    assert settings.scan.batch_size == 10_000
    assert settings.rules.sigma_mode == "sql"
    assert settings.scan.tables == ["*"]


def test_load_config_uses_global_config_when_present(tmp_path: Path, monkeypatch):
    home = tmp_path / "home"
    (home / ".config" / "vindex").mkdir(parents=True)
    (home / ".config" / "vindex" / "config.yaml").write_text(
        "scan:\n  batch_size: 42\n", encoding="utf-8"
    )
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))  # Windows
    settings = load_config(None)
    assert settings.scan.batch_size == 42


def test_load_config_defaults_when_global_absent(tmp_path: Path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))  # Windows
    settings = load_config(None)
    assert settings.scan.batch_size == 10_000


def test_standard_sources_include_new_feeds():
    from vindex.config import standard_sources
    from vindex.ioc.feeds import _PARSERS

    sources = {source.name: source for source in standard_sources()}
    for name in (
        "bartblaze-yara",
        "reversinglabs-yara",
        "yara-forge",
        "tor-exit-nodes",
        "awesome-lists-tor",
        "awesome-lists-sinkholed",
        "awesome-lists-dyndns",
    ):
        assert name in sources
    # Every IOC source must reference a parser that actually exists.
    for source in sources.values():
        if source.kind == "ioc" and source.parser:
            assert source.parser in _PARSERS, source.name


def test_evtx_yara_is_disabled_by_default():
    from vindex.config import EvtxConfig

    assert EvtxConfig().yara_dirs == []


def test_yara_db_full_reuses_file_rule_dirs():
    from vindex.config import RulesConfig

    full = RulesConfig(yara_dirs=["a"], yara_db_dirs=["b"])
    assert full.effective_yara_db_dirs == ["a"]  # full set is the default

    subset = RulesConfig(yara_dirs=["a"], yara_db_dirs=["b"], yara_db_full=False)
    assert subset.effective_yara_db_dirs == ["b"]

    off = RulesConfig(yara_dirs=["a"], yara_db_dirs=[], yara_db_full=False)
    assert off.effective_yara_db_dirs == []


def test_effective_max_workers_auto_is_cpu_aware(monkeypatch):
    from vindex.config import ScanConfig

    monkeypatch.setattr("vindex.config.os.cpu_count", lambda: 4)
    assert ScanConfig().effective_max_workers == 4

    # Capped at 8 on many-core hosts (disk/DB become the bottleneck).
    monkeypatch.setattr("vindex.config.os.cpu_count", lambda: 32)
    assert ScanConfig().effective_max_workers == 8

    # Unknown CPU count falls back to a single worker.
    monkeypatch.setattr("vindex.config.os.cpu_count", lambda: None)
    assert ScanConfig().effective_max_workers == 1


def test_effective_max_workers_explicit_wins(monkeypatch):
    from vindex.config import ScanConfig

    monkeypatch.setattr("vindex.config.os.cpu_count", lambda: 32)
    assert ScanConfig(max_workers=2).effective_max_workers == 2
    # Explicit values are still floored at 1.
    assert ScanConfig(max_workers=0).effective_max_workers == 1


def test_default_db_rule_dirs_include_internal_packs():
    """Internal Sigma/Python packs must run on database rows by default."""

    from vindex.config import _INTERNAL_RULES_ROOT, VindexSettings

    rules = VindexSettings().rules
    expected_subdirs = ("joomla", "wordpress", "generic")
    for subdir in expected_subdirs:
        expected = str(_INTERNAL_RULES_ROOT / subdir)
        assert expected in rules.sigma_dirs, f"{expected} not in sigma_dirs"
        assert expected in rules.python_dirs, f"{expected} not in python_dirs"
    # Internal pack paths are absolute and under the package data root.
    internal_subdirs = (
        "db", "generic", "joomla", "wordpress", "drupal",
        "magento", "moodle", "phpmyadmin", "prestashop",
    )
    for d in rules.sigma_dirs + rules.python_dirs:
        if any(sd in d for sd in internal_subdirs):
            assert d.startswith(str(_INTERNAL_RULES_ROOT)), d
    # Log and scenario packs are not row-level rules.
    assert not any("web-logs" in d or "scenarios" in d for d in rules.sigma_dirs)
    assert not any("web-logs" in d or "scenarios" in d for d in rules.python_dirs)
    assert rules.dsl_dirs == []
