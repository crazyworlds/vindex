"""Path enumeration reports filesystem errors instead of dropping paths."""

from __future__ import annotations

import os
from pathlib import Path

from vindex.core.paths import expand_paths


def _eio_scandir(monkeypatch, failing: Path) -> None:
    real_scandir = os.scandir

    def _scandir(path):
        if os.fspath(path) == str(failing):
            raise OSError(5, "Input/output error", str(failing))
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", _scandir)


def test_expand_paths_reports_unreadable_subdirectory(tmp_path, monkeypatch):
    (tmp_path / "good.log").write_text("x\n", encoding="utf-8")
    bad = tmp_path / "bad"
    bad.mkdir()
    _eio_scandir(monkeypatch, bad)
    errors: list[str] = []

    found = list(
        expand_paths([str(tmp_path)], on_error=lambda exc: errors.append(str(exc)))
    )

    assert [path.name for path in found] == ["good.log"]
    assert len(errors) == 1
    assert "Input/output error" in errors[0]


def test_expand_paths_reports_direct_path_stat_error(tmp_path, monkeypatch):
    target = tmp_path / "vanished.log"
    target.write_text("x\n", encoding="utf-8")
    real_stat = Path.stat

    def _stat(self, *args, **kwargs):
        if self == target:
            raise OSError(5, "Input/output error", str(target))
        return real_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", _stat)
    errors: list[str] = []

    assert (
        list(
            expand_paths(
                [str(target)], on_error=lambda exc: errors.append(str(exc))
            )
        )
        == []
    )
    assert len(errors) == 1
    assert "Input/output error" in errors[0]


def test_expand_paths_reports_unreadable_glob_base(tmp_path, monkeypatch):
    base = tmp_path / "evidence"
    base.mkdir()
    _eio_scandir(monkeypatch, base)
    errors: list[str] = []

    found = list(
        expand_paths(
            [str(base / "*.log")], on_error=lambda exc: errors.append(str(exc))
        )
    )

    assert found == []
    assert len(errors) == 1
    assert "Input/output error" in errors[0]
