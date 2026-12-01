"""Rule updater: download YARA and Sigma rules from official sources."""

from __future__ import annotations

import shutil
import tarfile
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
                    zf.extractall(dest_dir)
            elif tarfile.is_tarfile(archive):
                with tarfile.open(archive) as tf:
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
        self, source_url: str | None = None, dest_dir: str | Path = "rules/yara"
    ) -> Path:
        """Download official YARA rules into ``dest_dir``."""

        url = source_url or self.DEFAULT_YARA_URL
        dest = Path(dest_dir).expanduser()
        self.download_archive(url, dest)
        self._flatten(dest)
        return dest

    def update_sigma(
        self, source_url: str | None = None, dest_dir: str | Path = "rules/sigma"
    ) -> Path:
        """Download official Sigma rules into ``dest_dir``."""

        url = source_url or self.DEFAULT_SIGMA_URL
        dest = Path(dest_dir).expanduser()
        self.download_archive(url, dest)

        # SigmaHQ archive places rules under <repo>/rules/ and keeps the
        # emerging-threats / threat-hunting sets next to it.
        repo_root = dest / "sigma-master"
        sigma_rules_dir = repo_root / "rules"
        if sigma_rules_dir.exists():
            for item in sigma_rules_dir.iterdir():
                shutil.move(str(item), dest / item.name)
        for name in ("rules-emerging-threats", "rules-threat-hunting"):
            source = repo_root / name
            if source.exists():
                target = dest / name
                if target.exists():
                    shutil.rmtree(target)
                shutil.move(str(source), str(target))

        self._flatten(dest)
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
