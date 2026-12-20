"""Worker spawn helpers: avoid importlib scanning an unreadable working dir."""

from __future__ import annotations

import os
import sys

from vindex.utils.spawn import child_sys_path, safe_worker_spawn


def test_child_sys_path_drops_cwd_unless_it_is_the_package(tmp_path, monkeypatch):
    cwd = tmp_path / "evidence"
    good = tmp_path / "good"
    bad = tmp_path / "bad"
    archive = tmp_path / "archive.zip"
    for directory in (cwd, good, bad):
        directory.mkdir()
    archive.write_text("zip placeholder", encoding="utf-8")

    monkeypatch.setattr(os, "getcwd", lambda: str(cwd))
    real_scandir = os.scandir

    def _scandir(path):
        if str(path) == str(bad):
            raise OSError(5, "Input/output error", str(bad))
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", _scandir)
    result = child_sys_path(
        ["", str(cwd), str(bad), str(good), str(archive)]
    )
    assert "" not in result
    assert str(cwd) not in result
    assert str(bad) not in result
    assert str(good) in result
    assert str(archive) in result


def test_safe_worker_spawn_sets_and_restores_state(tmp_path, monkeypatch):
    bad = tmp_path / "bad"
    bad.mkdir()
    monkeypatch.delenv("PYTHONSAFEPATH", raising=False)
    monkeypatch.setattr(os, "getcwd", lambda: str(tmp_path))
    monkeypatch.setattr(sys, "path", ["", str(bad), "/usr/lib/python3.14"])
    real_scandir = os.scandir

    def _scandir(path):
        if str(path) == str(bad):
            raise OSError(5, "Input/output error", str(bad))
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", _scandir)
    original = list(sys.path)
    with safe_worker_spawn():
        assert os.environ["PYTHONSAFEPATH"] == "1"
        assert "" not in sys.path
        assert str(bad) not in sys.path
    assert "PYTHONSAFEPATH" not in os.environ
    assert sys.path == original


def test_safe_worker_spawn_restores_existing_env(monkeypatch):
    monkeypatch.setenv("PYTHONSAFEPATH", "0")
    with safe_worker_spawn():
        assert os.environ["PYTHONSAFEPATH"] == "1"
    assert os.environ["PYTHONSAFEPATH"] == "0"
