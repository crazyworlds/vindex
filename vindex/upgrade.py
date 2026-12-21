"""Self-upgrade: reinstall Vindex from wherever it was installed.

``vindex upgrade`` inspects the installed distribution's ``direct_url.json``
(written by pip) to learn whether Vindex came from PyPI, a local checkout
(editable or not) or a git URL, then runs the matching ``pip install`` again.
For a local git checkout it can also ``git pull`` first, so a single command
refreshes the code and the installed copy.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from vindex import display_version
from vindex.exceptions import VindexError
from vindex.log import log

# Distribution name on PyPI. The bare name "vindex" belongs to an unrelated project.
_PYPI_NAME = "vindex-dfir"
# Names searched in install metadata: installs made before the rename used "vindex".
_DIST_NAMES = (_PYPI_NAME, "vindex")


@dataclass
class UpgradePlan:
    """What ``vindex upgrade`` is going to do."""

    version: str
    kind: str  # pypi | local | editable | git
    source: str | None
    pull: bool
    pip_args: list[str]
    interpreter: str = ""
    blocked_reason: str | None = None
    branch: str | None = None

    def describe(self) -> str:
        if self.kind == "pypi":
            return f"reinstall from PyPI ({_PYPI_NAME})"
        if self.kind == "editable":
            return f"reinstall editable install from {self.source}"
        if self.kind == "git":
            return f"reinstall from git ({self.source})"
        return f"reinstall from {self.source}"


def _in_venv() -> bool:
    return sys.prefix != getattr(sys, "base_prefix", sys.prefix)


def _externally_managed() -> bool:
    try:
        import sysconfig

        marker = Path(sysconfig.get_path("stdlib")) / "EXTERNALLY-MANAGED"
        return marker.exists()
    except Exception:  # noqa: BLE001
        return False


def _direct_url() -> dict | None:
    """Return the pip ``direct_url.json`` payload, if any."""

    import importlib.metadata as metadata

    raw: str | None = None
    for name in _DIST_NAMES:
        try:
            raw = metadata.distribution(name).read_text("direct_url.json")
        except Exception:  # noqa: BLE001 - metadata is best effort
            continue
        if raw:
            break
    if not raw:
        return None
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        return None


def _local_path(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    path = urllib.request.url2pathname(parsed.path)
    return path


def _is_git_repo(path: str | None) -> bool:
    return bool(path) and (Path(path) / ".git").exists()


def _venv_python(directory: Path) -> str | None:
    for name in (".venv", "venv", "env"):
        base = directory / name
        for candidate in (base / "bin" / "python", base / "Scripts" / "python.exe"):
            if candidate.exists():
                return str(candidate)
    return None


def _venv_belongs_to_project(project_dir: Path, python: str) -> bool:
    """Whether a detected venv looks like a Vindex project environment.

    A bare ``venv``/``.venv``/``env`` folder in a parent directory (for example
    ``~/venv`` unrelated to Vindex) must not capture ``vindex upgrade``: accept
    it only when the directory is a project root (``pyproject.toml``) or the
    venv already contains a Vindex installation.
    """

    if (project_dir / "pyproject.toml").exists():
        return True
    root = Path(os.path.abspath(python)).parent.parent
    patterns = (
        "lib/python*/site-packages",
        "Lib/site-packages",
    )
    for pattern in patterns:
        for site_dir in root.glob(pattern):
            if any(site_dir.glob("vindex*.dist-info")) or any(
                site_dir.glob("vindex*.egg-info")
            ):
                return True
    return False


def find_venv_python(start: Path | None = None) -> str | None:
    """Find a project virtualenv's interpreter by walking up from ``start``.

    Also honours an already-set ``VIRTUAL_ENV``. Returns ``None`` when nothing
    is found. Used to re-enter the venv when ``vindex`` is run from a system or
    pipx install outside it.
    """

    env = os.environ.get("VIRTUAL_ENV")
    if env:
        for candidate in (
            Path(env) / "bin" / "python",
            Path(env) / "Scripts" / "python.exe",
        ):
            if candidate.exists():
                return str(candidate)

    directory = (start or Path.cwd()).resolve()
    for current in (directory, *directory.parents):
        found = _venv_python(current)
        if found and _venv_belongs_to_project(current, found):
            return found
        if (current / ".git").exists():
            break
    return None


def venv_project(python: str) -> Path | None:
    """Return the project directory that owns a venv interpreter, if any."""

    # Do not resolve symlinks: a venv's bin/python usually points at the base
    # interpreter, so resolving would leave the venv directory.
    resolved = Path(os.path.abspath(python))
    for parent in resolved.parents:
        if (parent / "pyproject.toml").exists():
            return parent
    return None



def plan_upgrade(
    source: str | None = None,
    *,
    no_deps: bool = False,
    editable: bool | None = None,
    pull: bool | None = None,
    python: str | None = None,
    break_system: bool = False,
    branch: str | None = None,
) -> UpgradePlan:
    """Build the upgrade plan from the install metadata (or an override)."""

    deps_flag = ["--no-deps"] if no_deps else []
    kind = "pypi"
    resolved: str | None = None
    is_editable = False

    if source:
        resolved = source
        lowered = source.lower()
        if lowered.startswith("git+"):
            kind = "git"
        elif lowered in {".", ".."} or lowered.startswith(("/", "~", "file://")):
            kind = "local"
            resolved = _local_path(source[7:]) if lowered.startswith("file://") else source
        else:
            # pip requirement spec (name, name==x, path to wheel, ...)
            kind = "pypi"
        if editable:
            is_editable = True
            kind = "editable"
    else:
        direct = _direct_url()
        if direct:
            url = str(direct.get("url") or "")
            dir_info = direct.get("dir_info") or {}
            if url.startswith("file://"):
                resolved = _local_path(url)
                is_editable = bool(dir_info.get("editable"))
                kind = "editable" if is_editable else "local"
            elif url.startswith("git+"):
                resolved = url
                kind = "git"

    if editable is not None:
        is_editable = editable

    # Branch handling: git checkouts default to "main" when no branch is given.
    effective_branch = branch
    if effective_branch is None and kind in {"local", "editable", "git"}:
        effective_branch = "main"
    if kind == "git" and effective_branch and resolved:
        # Encode the branch directly in a git+URL source: git+URL@branch.
        last_segment = resolved.rsplit("/", 1)[-1]
        if "@" not in last_segment:
            resolved = f"{resolved}@{effective_branch}"
        effective_branch = None

    do_pull = pull
    if do_pull is None:
        do_pull = kind in {"local", "editable", "git"} and _is_git_repo(resolved)

    interpreter = python or sys.executable
    pip_args = [interpreter, "-m", "pip", "install", "--upgrade", *deps_flag]
    if break_system:
        pip_args.append("--break-system-packages")
    # A local checkout can carry the same version string; force the rebuild so
    # pulled code actually replaces the installed copy.
    if kind in {"local", "editable"}:
        pip_args.append("--force-reinstall")
    if source is None and kind == "pypi" and resolved is None:
        pip_args.append(_PYPI_NAME)
    elif is_editable and resolved:
        pip_args.append("-e")
        pip_args.append(resolved)
    elif resolved:
        pip_args.append(resolved)
    else:
        pip_args.append(_PYPI_NAME)

    blocked: str | None = None
    if (
        python is None
        and not _in_venv()
        and _externally_managed()
        and not break_system
    ):
        blocked = (
            "The running Python is externally managed (PEP 668) and is not a "
            "virtualenv, so pip would refuse to install. Activate the project "
            "venv first (source .venv/bin/activate), or pass "
            "--python .venv/bin/python, or use --break-system-packages."
        )

    return UpgradePlan(
        version=display_version(),
        kind=kind,
        source=resolved,
        pull=bool(do_pull),
        pip_args=pip_args,
        interpreter=interpreter,
        blocked_reason=blocked,
        branch=effective_branch,
    )


def run_upgrade(plan: UpgradePlan, *, stream: bool = True) -> int:
    """Execute the plan; return the pip exit code."""

    if plan.pull and plan.kind in {"local", "editable"} and plan.source:
        if _is_git_repo(plan.source):
            if plan.branch:
                checkout_cmd = ["git", "-C", plan.source, "checkout", plan.branch]
                if stream:
                    log(f"{' '.join(checkout_cmd)}", stream=sys.stdout)
                result = subprocess.run(checkout_cmd)  # noqa: S603 - fixed command
                if result.returncode != 0:
                    raise VindexError(
                        f"git checkout {plan.branch} failed; pass --branch with a "
                        "valid branch name then retry `vindex upgrade`."
                    )
            pull_cmd = ["git", "-C", plan.source, "pull", "--ff-only"]
            if stream:
                log(f"{' '.join(pull_cmd)}", stream=sys.stdout)
            result = subprocess.run(pull_cmd)  # noqa: S603 - fixed command
            if result.returncode != 0:
                raise VindexError(
                    "git pull failed; resolve the checkout manually then retry "
                    "`vindex upgrade`."
                )

    if stream:
        log(f"{' '.join(plan.pip_args)}", stream=sys.stdout)
    result = subprocess.run(plan.pip_args)  # noqa: S603 - built from fixed parts
    return result.returncode
