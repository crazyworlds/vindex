"""Rule updater: download YARA and Sigma rules from official sources."""

from __future__ import annotations

import shutil
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path

from vindex.exceptions import RuleError


class RuleUpdater:
    """Downloads rule sets from official/upstream repositories."""

    # Upstream archives (configurable via settings).
    DEFAULT_YARA_URL = (
        "https://github.com/Yara-Rules/rules/archive/refs/heads/master.zip"
    )
    DEFAULT_SIGMA_URL = (
        "https://github.com/SigmaHQ/sigma/archive/refs/heads/master.zip"
    )
    DEFAULT_HAYABUSA_URL = (
        "https://github.com/Yamato-Security/hayabusa-rules/"
        "archive/refs/heads/main.zip"
    )

    def __init__(self, cache_dir: str = "~/.cache/vindex/rules-updates") -> None:
        self.cache_dir = Path(cache_dir).expanduser()
        self.cache_dir.mkdir(parents=True, exist_ok=True)

    def download_file(self, url: str, dest: Path) -> Path:
        """Download a single file from ``url`` into ``dest``."""

        dest.parent.mkdir(parents=True, exist_ok=True)
        try:
            with urllib.request.urlopen(url, timeout=60) as resp, dest.open(
                "wb"
            ) as out:
                shutil.copyfileobj(resp, out)
        except Exception as exc:
            raise RuleError(f"Failed to download {url}: {exc}") from exc
        return dest

    def download_archive(self, url: str, dest_dir: Path) -> Path:
        """Download a ZIP/TAR archive and extract it into ``dest_dir``."""

        dest_dir.mkdir(parents=True, exist_ok=True)
        archive = self.cache_dir / f"rule-archive-{abs(hash(url))}"
        try:
            self.download_file(url, archive)
        except RuleError:
            raise

        try:
            if zipfile.is_zipfile(archive):
                with zipfile.ZipFile(archive) as zf:
                    _check_members(zf.namelist(), dest_dir)
                    zf.extractall(dest_dir)
            elif tarfile.is_tarfile(archive):
                with tarfile.open(archive) as tf:
                    _check_members(tf.getnames(), dest_dir)
                    tf.extractall(dest_dir)
            else:
                raise RuleError(
                    f"Downloaded archive is not a ZIP or TAR: {url}"
                )
        except (zipfile.BadZipFile, tarfile.TarError, OSError) as exc:
            raise RuleError(f"Failed to extract archive from {url}: {exc}") from exc
        finally:
            try:
                archive.unlink()
            except OSError:
                pass
        return dest_dir

    def update_yara(
        self, source_url: str | None = None, dest_dir: str | Path = "rules/external/yara"
    ) -> Path:
        """Download official YARA rules into ``dest_dir``.

        The destination is replaced as a whole so re-running the update never
        leaves stale or duplicated trees (for example a nested ``rules-master``
        next to a previous extraction).
        """

        url = source_url or self.DEFAULT_YARA_URL
        dest = Path(dest_dir).expanduser()
        with tempfile.TemporaryDirectory(prefix="vindex-yara-") as tmp:
            staging = Path(tmp) / "rules"
            staging.mkdir()
            self.download_archive(url, staging)
            self._flatten(staging)
            _replace_directory(staging, dest)
        return dest

    def update_sigma(
        self, source_url: str | None = None, dest_dir: str | Path = "rules/external/sigma"
    ) -> Path:
        """Download official Sigma rules into ``dest_dir``."""

        url = source_url or self.DEFAULT_SIGMA_URL
        dest = Path(dest_dir).expanduser()
        with tempfile.TemporaryDirectory(prefix="vindex-sigma-") as tmp:
            staging = Path(tmp) / "sigma"
            staging.mkdir()
            self.download_archive(url, staging)

            # SigmaHQ archive places rules under <repo>/rules/ and keeps the
            # compliance/DFIR/emerging-threats/threat-hunting sets next to it.
            repo_root = staging / "sigma-master"
            sigma_rules_dir = repo_root / "rules"
            if sigma_rules_dir.exists():
                for item in sigma_rules_dir.iterdir():
                    shutil.move(str(item), staging / item.name)
            if repo_root.exists():
                for item in repo_root.iterdir():
                    if not item.is_dir() or not item.name.startswith("rules-"):
                        continue
                    target = staging / item.name
                    if target.exists():
                        shutil.rmtree(target)
                    shutil.move(str(item), str(target))
                shutil.rmtree(repo_root, ignore_errors=True)

            self._flatten(staging)
            _replace_directory(staging, dest)
        return dest

    def update_hayabusa(
        self,
        source_url: str | None = None,
        dest_dir: str | Path = "rules/external/hayabusa",
    ) -> Path:
        """Download Hayabusa rules into ``dest_dir``.

        The repository layout (``sigma/``, ``hayabusa/`` and ``config/``) is
        preserved because the EVTX loader uses the curated Sigma trees and the
        rule exclusion lists from ``config/``.
        """

        url = source_url or self.DEFAULT_HAYABUSA_URL
        dest = Path(dest_dir).expanduser()
        with tempfile.TemporaryDirectory(prefix="vindex-hayabusa-") as tmp:
            staging = Path(tmp) / "hayabusa"
            staging.mkdir()
            self.download_archive(url, staging)
            self._flatten(staging)
            _replace_directory(staging, dest)
        return dest

    def _flatten(self, dest: Path) -> None:
        """If the archive extracted into a single nested dir, move contents up."""

        children = [p for p in dest.iterdir() if p.is_dir()]
        files_at_root = [p for p in dest.iterdir() if p.is_file()]
        if len(children) == 1 and not files_at_root:
            inner = children[0]
            for item in inner.iterdir():
                shutil.move(str(item), dest / item.name)
            try:
                inner.rmdir()
            except OSError:
                pass


def _check_members(names: list[str], destination: Path) -> None:
    """Reject absolute paths and ``..`` entries (zip-slip protection)."""

    root = destination.resolve()
    for name in names:
        target = (destination / name).resolve()
        if not target.is_relative_to(root):
            raise RuleError(f"Archive member escapes the destination: {name}")


def _replace_directory(source: Path, destination: Path) -> None:
    """Replace ``destination`` with ``source`` in one step."""

    destination = destination.expanduser()
    if destination.exists():
        shutil.rmtree(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(source), str(destination))
