"""`vindex upgrade` planning: install-source detection and pip command."""

from __future__ import annotations

import sys

import vindex.upgrade as up


def test_default_is_pypi(monkeypatch):
    monkeypatch.setattr(up, "_direct_url", lambda: None)
    plan = up.plan_upgrade()
    assert plan.kind == "pypi"
    assert plan.pip_args[-1] == "vindex"
    assert plan.pip_args[:4] == [sys.executable, "-m", "pip", "install"]


def test_detects_local_direct_url(monkeypatch, tmp_path):
    url = "file://" + str(tmp_path)
    monkeypatch.setattr(up, "_direct_url", lambda: {"url": url, "dir_info": {}})
    plan = up.plan_upgrade()
    assert plan.kind == "local"
    assert plan.source == str(tmp_path)
    # No .git in tmp_path -> no pull.
    assert plan.pull is False
    assert plan.pip_args[-1] == str(tmp_path)


def test_detects_editable(monkeypatch, tmp_path):
    url = "file://" + str(tmp_path)
    monkeypatch.setattr(
        up, "_direct_url", lambda: {"url": url, "dir_info": {"editable": True}}
    )
    plan = up.plan_upgrade()
    assert plan.kind == "editable"
    assert "-e" in plan.pip_args


def test_git_url_source():
    plan = up.plan_upgrade("git+https://example.com/x.git")
    assert plan.kind == "git"
    assert "git+https://example.com/x.git" in plan.pip_args


def test_no_deps_flag(monkeypatch):
    monkeypatch.setattr(up, "_direct_url", lambda: None)
    plan = up.plan_upgrade(no_deps=True)
    assert "--no-deps" in plan.pip_args
