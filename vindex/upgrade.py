"""Self-upgrade: reinstall Vindex from wherever it was installed.

``vindex upgrade`` inspects the installed distribution's ``direct_url.json``
(written by pip) to learn whether Vindex came from PyPI, a local checkout
(editable or not) or a git URL, then runs the matching ``pip install`` again.
For a local git checkout it can also ``git pull`` first, so a single command
refreshes the code and the installed copy.
"""

from __future__ import annotations

import json
import subprocess
import sys
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from vindex import __version__
from vindex.exceptions import VindexError

_PYPI_NAME = "vindex"


@dataclass
class UpgradePlan:
    """What ``vindex upgrade`` is going to do."""

    version: str
    kind: str  # pypi | local | editable | git
    source: str | None
    pull: bool
    pip_args: list[str]

    def describe(self) -> str:
        if self.kind == "pypi":
            return f"reinstall from PyPI ({_PYPI_NAME})"
        if self.kind == "editable":
            return f"reinstall editable install from {self.source}"
        if self.kind == "git":
            return f"reinstall from git ({self.source})"
        return f"reinstall from {self.source}"


def _direct_url() -> dict | None:
    """Return the pip ``direct_url.json`` payload, if any."""

    try:
        import importlib.metadata as metadata

        dist = metadata.distribution(_PYPI_NAME)
        raw = dist.read_text("direct_url.json")
    except Exception:  # noqa: BLE001 - metadata is best effort
        return None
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


def plan_upgrade(
    source: str | None = None,
    *,
    no_deps: bool = False,
    editable: bool | None = None,
    pull: bool | None = None,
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

    do_pull = pull
    if do_pull is None:
        do_pull = kind in {"local", "editable", "git"} and _is_git_repo(resolved)

    pip_args = [sys.executable, "-m", "pip", "install", "--upgrade", *deps_flag]
    if source is None and kind == "pypi" and resolved is None:
        pip_args.append(_PYPI_NAME)
    elif is_editable and resolved:
        pip_args.append("-e")
        pip_args.append(resolved)
    elif resolved:
        pip_args.append(resolved)
    else:
        pip_args.append(_PYPI_NAME)

    return UpgradePlan(
        version=__version__,
        kind=kind,
        source=resolved,
        pull=bool(do_pull),
        pip_args=pip_args,
    )


def run_upgrade(plan: UpgradePlan, *, stream: bool = True) -> int:
    """Execute the plan; return the pip exit code."""

    if plan.pull and plan.kind in {"local", "editable"} and plan.source:
        if _is_git_repo(plan.source):
            pull_cmd = ["git", "-C", plan.source, "pull", "--ff-only"]
            if stream:
                print(f"[vindex] {' '.join(pull_cmd)}")
            result = subprocess.run(pull_cmd)  # noqa: S603 - fixed command
            if result.returncode != 0:
                raise VindexError(
                    "git pull failed; resolve the checkout manually then retry "
                    "`vindex upgrade`."
                )

    if stream:
        print(f"[vindex] {' '.join(plan.pip_args)}")
    result = subprocess.run(plan.pip_args)  # noqa: S603 - built from fixed parts
    return result.returncode
