"""Tests for the unified updater and configurable extra sources."""

from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

from vindex.config import VindexSettings
from vindex.updater import UpdateRunner, _detect_ioc_format


def _settings(tmp_path: Path, sources: list[dict]) -> VindexSettings:
    return VindexSettings.model_validate(
        {
            "update": {
                "extra_rules_dir": str(tmp_path / "rules" / "extra"),
                "ioc_dir": str(tmp_path / "iocs" / "feeds"),
                "feeds": [],
                "standard_sources": False,
                "sources": sources,
            }
        }
    )


def _zip_repo(tmp_path: Path) -> Path:
    archive = tmp_path / "rules.zip"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr("repo-master/rules/windows/test_rule.yml", "title: test\n")
        handle.writestr("repo-master/rules/linux/other.yaml", "title: other\n")
        handle.writestr("repo-master/README.md", "not a rule\n")
    return archive


def test_sigma_archive_installs_only_rules(tmp_path):
    archive = _zip_repo(tmp_path)
    settings = _settings(
        tmp_path,
        [{"name": "extra-sigma", "kind": "sigma", "url": archive.as_uri()}],
    )

    results = UpdateRunner(settings).run(only="sources")

    assert len(results) == 1
    assert results[0].ok, results[0].error
    assert results[0].count == 2
    installed = Path(settings.update.extra_rules_dir) / "sigma" / "extra-sigma"
    assert (installed / "rules/windows/test_rule.yml").exists()
    assert (installed / "rules/linux/other.yaml").exists()
    assert not (installed / "README.md").exists()


def test_hayabusa_archive_keeps_repo_layout(tmp_path):
    from vindex.rules.updater import RuleUpdater

    archive = tmp_path / "hayabusa.zip"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr("hayabusa-rules-main/sigma/builtin/rule.yml", "title: s\n")
        handle.writestr("hayabusa-rules-main/hayabusa/builtin/rule.yml", "title: h\n")
        handle.writestr("hayabusa-rules-main/config/exclude_rules.txt", "# ids\n")
    dest = tmp_path / "rules" / "hayabusa"

    RuleUpdater(cache_dir=str(tmp_path / "cache")).update_hayabusa(
        source_url=archive.as_uri(), dest_dir=dest
    )

    assert (dest / "sigma" / "builtin" / "rule.yml").exists()
    assert (dest / "hayabusa" / "builtin" / "rule.yml").exists()
    assert (dest / "config" / "exclude_rules.txt").exists()


def test_base_update_includes_hayabusa(tmp_path, monkeypatch):
    settings = VindexSettings.model_validate(
        {
            "update": {
                "feeds": [],
                "standard_sources": False,
                "yara_dest": str(tmp_path / "yara"),
                "sigma_dest": str(tmp_path / "sigma"),
                "hayabusa_dest": str(tmp_path / "hayabusa"),
            }
        }
    )

    def _fake(self, source_url=None, dest_dir=None):
        dest = Path(dest_dir)
        dest.mkdir(parents=True, exist_ok=True)
        (dest / "rule.yml").write_text("title: x\n", encoding="utf-8")
        return dest

    monkeypatch.setattr("vindex.rules.updater.RuleUpdater.update_yara", _fake)
    monkeypatch.setattr("vindex.rules.updater.RuleUpdater.update_sigma", _fake)
    monkeypatch.setattr("vindex.rules.updater.RuleUpdater.update_hayabusa", _fake)

    results = UpdateRunner(settings).run(only="base")

    assert [result.name for result in results] == [
        "yara-base",
        "sigma-base",
        "hayabusa-base",
    ]
    assert all(result.ok for result in results)
    assert results[2].path == tmp_path / "hayabusa"


def test_sigma_single_file_source(tmp_path):
    rule = tmp_path / "custom.yml"
    rule.write_text("title: single\n", encoding="utf-8")
    settings = _settings(
        tmp_path, [{"name": "single", "kind": "sigma", "url": rule.as_uri()}]
    )

    result = UpdateRunner(settings).run(only="sources")[0]

    assert result.ok, result.error
    assert result.count == 1
    assert (Path(settings.update.extra_rules_dir) / "sigma/single/single.yml").exists()


def test_yara_archive_with_include_filter(tmp_path):
    archive = tmp_path / "yara.zip"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr("repo/yara/webshells/php.yar", "rule php { condition: true }")
        handle.writestr("repo/yara/malware/apt.yar", "rule apt { condition: true }")
        handle.writestr("repo/docs/readme.txt", "docs")
    settings = _settings(
        tmp_path,
        [
            {
                "name": "extra-yara",
                "kind": "yara",
                "url": archive.as_uri(),
                "include": ["yara/webshells/*.yar"],
            }
        ],
    )

    result = UpdateRunner(settings).run(only="sources")[0]

    assert result.ok, result.error
    assert result.count == 1
    installed = Path(settings.update.extra_rules_dir) / "yara" / "extra-yara"
    assert (installed / "yara/webshells/php.yar").exists()
    assert not (installed / "yara/malware/apt.yar").exists()


def test_ioc_text_source_is_detected_and_normalised(tmp_path):
    source = tmp_path / "domains.txt"
    source.write_text("# comment\nevil.example\nbad.example\n", encoding="utf-8")
    settings = _settings(
        tmp_path,
        [{"name": "domains", "kind": "ioc", "url": source.as_uri(), "severity": "HIGH"}],
    )

    result = UpdateRunner(settings).run(only="sources")[0]

    assert result.ok, result.error
    assert result.count == 2
    output = Path(settings.update.ioc_dir) / "domains.csv"
    assert "evil.example" in output.read_text()
    assert "HIGH" in output.read_text()


def test_ioc_csv_source_keeps_types(tmp_path):
    source = tmp_path / "iocs.csv"
    source.write_text(
        "type,value,source,tags,severity,meta_json\n"
        "domain,evil.example,manual,test,HIGH,{}\n"
        "ipv4,10.0.0.1,manual,test,MEDIUM,{}\n",
        encoding="utf-8",
    )
    settings = _settings(
        tmp_path, [{"name": "manual", "kind": "ioc", "url": source.as_uri()}]
    )

    result = UpdateRunner(settings).run(only="sources")[0]

    assert result.ok, result.error
    assert result.count == 2


def test_feeds_are_updated_from_settings(tmp_path, monkeypatch):
    settings = VindexSettings.model_validate(
        {
            "update": {
                "ioc_dir": str(tmp_path / "feeds"),
                "feeds": ["tweetfeed"],
                "sources": [],
            }
        }
    )

    calls = []

    def fake_update_feed(name, dest, auth_key=None, timeout=60):
        calls.append((name, str(dest), auth_key))
        path = tmp_path / "feeds" / f"{name}.csv"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("type,value\n", encoding="utf-8")
        return path, 1

    monkeypatch.setattr("vindex.updater.update_feed", fake_update_feed)
    results = UpdateRunner(settings).run(only="feeds")

    assert results[0].ok
    assert calls == [("tweetfeed", str(tmp_path / "feeds"), None)]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("https://a.example/x\nhttps://b.example/y\n", "urls"),
        ("1.2.3.4\n5.6.7.8\n", "plain_ip"),
        ("10.0.0.0/8\n192.168.0.0/16\n", "cidr"),
        ("evil.example\nbad.example\n", "domains"),
        ("type,value\ndomain,evil.example\n", "csv"),
        ('{"Event": {"Attribute": []}}', "misp"),
        ('{"type": "bundle", "objects": []}', "stix"),
    ],
)
def test_ioc_format_detection(text, expected):
    assert _detect_ioc_format("https://example.test/file", text) == expected


def test_unknown_kind_is_reported(tmp_path):
    settings = _settings(
        tmp_path, [{"name": "weird", "kind": "auto", "url": "https://example.test/data"}]
    )
    result = UpdateRunner(settings).run(only="sources")[0]
    assert not result.ok
    assert "Cannot infer" in (result.error or "")


def test_standard_sources_are_configured_by_default(tmp_path):
    settings = VindexSettings.model_validate({"update": {}})
    names = {source.name for source in UpdateRunner(settings).sources()}
    expected = {
        "signature-base",
        "signature-base-c2",
        "trellix-yara",
        "eset-yara",
        "citizenlab-yara",
        "reversinglabs-yara",
        "yara-forge",
    }
    assert expected <= names


def test_emergency_update_skips_base_archives(tmp_path, monkeypatch):
    settings = _settings(tmp_path, [])
    runner = UpdateRunner(settings)
    calls: list[str] = []
    monkeypatch.setattr(runner, "_update_base", lambda: calls.append("base") or [])
    monkeypatch.setattr(runner, "_update_sources", lambda: calls.append("sources") or [])
    monkeypatch.setattr(
        runner, "_update_feeds", lambda auth_key: calls.append("feeds") or []
    )

    runner.run(only="emergency")

    assert calls == ["sources", "feeds"]


def test_user_sources_extend_and_override_standard_set(tmp_path):
    settings = VindexSettings.model_validate(
        {
            "update": {
                "feeds": [],
                "sources": [
                    {"name": "internal", "kind": "sigma", "url": "https://x.test/a.zip"},
                    {"name": "eset-yara", "kind": "yara", "url": "https://x.test/custom.zip"},
                ],
            }
        }
    )
    sources = {source.name: source for source in UpdateRunner(settings).sources()}
    assert "signature-base" in sources
    assert "internal" in sources
    assert sources["eset-yara"].url == "https://x.test/custom.zip"
