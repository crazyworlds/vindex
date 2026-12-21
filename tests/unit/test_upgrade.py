"""`vindex upgrade` planning: install-source detection and pip command."""

from __future__ import annotations

import sys

import vindex.upgrade as up


def test_default_is_pypi(monkeypatch):
    monkeypatch.setattr(up, "_direct_url", lambda: None)
    plan = up.plan_upgrade()
    assert plan.kind == "pypi"
    assert plan.pip_args[-1] == "vindex-dfir"
    assert plan.pip_args[:4] == [sys.executable, "-m", "pip", "install"]


def test_direct_url_falls_back_to_legacy_dist_name(monkeypatch):
    """Checkouts installed before the rename are still recognised as such."""
    import importlib.metadata as metadata

    class _Dist:
        def read_text(self, name):
            assert name == "direct_url.json"
            return '{"url": "file:///src/vindex", "dir_info": {"editable": false}}'

    def fake_distribution(name):
        if name == "vindex":
            return _Dist()
        raise metadata.PackageNotFoundError(name)

    monkeypatch.setattr(metadata, "distribution", fake_distribution)
    direct = up._direct_url()
    assert direct is not None
    assert direct["url"] == "file:///src/vindex"


def test_detects_local_direct_url(monkeypatch, tmp_path):
    url = tmp_path.as_uri()
    monkeypatch.setattr(up, "_direct_url", lambda: {"url": url, "dir_info": {}})
    plan = up.plan_upgrade()
    assert plan.kind == "local"
    assert plan.source == str(tmp_path)
    # No .git in tmp_path -> no pull.
    assert plan.pull is False
    assert plan.pip_args[-1] == str(tmp_path)


def test_detects_editable(monkeypatch, tmp_path):
    url = tmp_path.as_uri()
    monkeypatch.setattr(
        up, "_direct_url", lambda: {"url": url, "dir_info": {"editable": True}}
    )
    plan = up.plan_upgrade()
    assert plan.kind == "editable"
    assert "-e" in plan.pip_args


def test_git_url_source():
    plan = up.plan_upgrade("git+https://example.com/x.git")
    assert plan.kind == "git"
    # Default branch (main) is encoded in the git URL.
    assert "git+https://example.com/x.git@main" in plan.pip_args


def test_git_url_branch_is_encoded():
    plan = up.plan_upgrade("git+https://example.com/x.git", branch="dev")
    assert plan.kind == "git"
    assert "git+https://example.com/x.git@dev" in plan.pip_args
    # Branch is baked into the URL, so no separate checkout is needed.
    assert plan.branch is None


def test_local_checkout_defaults_to_main(monkeypatch, tmp_path):
    (tmp_path / ".git").mkdir()
    url = tmp_path.as_uri()
    monkeypatch.setattr(up, "_direct_url", lambda: {"url": url, "dir_info": {}})
    plan = up.plan_upgrade()
    assert plan.kind == "local"
    assert plan.pull is True
    assert plan.branch == "main"


def test_local_checkout_explicit_branch(monkeypatch, tmp_path):
    (tmp_path / ".git").mkdir()
    url = tmp_path.as_uri()
    monkeypatch.setattr(up, "_direct_url", lambda: {"url": url, "dir_info": {}})
    plan = up.plan_upgrade(branch="release")
    assert plan.branch == "release"


def test_no_deps_flag(monkeypatch):
    monkeypatch.setattr(up, "_direct_url", lambda: None)
    plan = up.plan_upgrade(no_deps=True)
    assert "--no-deps" in plan.pip_args


def test_blocked_when_externally_managed_without_venv(monkeypatch):
    monkeypatch.setattr(up, "_direct_url", lambda: None)
    monkeypatch.setattr(up, "_in_venv", lambda: False)
    monkeypatch.setattr(up, "_externally_managed", lambda: True)
    plan = up.plan_upgrade()
    assert plan.blocked_reason is not None
    assert "virtualenv" in plan.blocked_reason


def test_break_system_packages_unblocks_and_flags(monkeypatch):
    monkeypatch.setattr(up, "_direct_url", lambda: None)
    monkeypatch.setattr(up, "_in_venv", lambda: False)
    monkeypatch.setattr(up, "_externally_managed", lambda: True)
    plan = up.plan_upgrade(break_system=True)
    assert plan.blocked_reason is None
    assert "--break-system-packages" in plan.pip_args


def test_python_override_used_and_not_blocked(monkeypatch):
    monkeypatch.setattr(up, "_direct_url", lambda: None)
    monkeypatch.setattr(up, "_in_venv", lambda: False)
    monkeypatch.setattr(up, "_externally_managed", lambda: True)
    plan = up.plan_upgrade(python=".venv/bin/python")
    assert plan.pip_args[0] == ".venv/bin/python"
    assert plan.blocked_reason is None


def test_find_venv_python(tmp_path, monkeypatch):
    if sys.platform == "win32":
        venv = tmp_path / ".venv" / "Scripts"
        executable = "python.exe"
    else:
        venv = tmp_path / ".venv" / "bin"
        executable = "python"
    venv.mkdir(parents=True)
    py = venv / executable
    py.write_text("")
    (tmp_path / "pyproject.toml").write_text("[project]\nname='x'\n")
    monkeypatch.chdir(tmp_path)
    found = up.find_venv_python()
    assert found is not None and found.endswith(("python", "python.exe"))
    assert up.venv_project(found) == tmp_path


def test_find_venv_python_skips_unrelated_venv(tmp_path, monkeypatch):
    if sys.platform == "win32":
        venv = tmp_path / "venv" / "Scripts"
        executable = "python.exe"
    else:
        venv = tmp_path / "venv" / "bin"
        executable = "python"
    venv.mkdir(parents=True)
    (venv / executable).write_text("")
    # No pyproject.toml and no Vindex installed: unrelated home venv.
    monkeypatch.chdir(tmp_path)
    assert up.find_venv_python() is None


def test_venv_project_requires_pyproject(tmp_path):
    if sys.platform == "win32":
        venv = tmp_path / ".venv" / "Scripts"
        executable = "python.exe"
    else:
        venv = tmp_path / ".venv" / "bin"
        executable = "python"
    venv.mkdir(parents=True)
    py = venv / executable
    py.write_text("")
    # No pyproject.toml -> not a project root.
    assert up.venv_project(str(py)) is None
    (tmp_path / "pyproject.toml").write_text("[project]\nname='x'\n")
    assert up.venv_project(str(py)) == tmp_path
