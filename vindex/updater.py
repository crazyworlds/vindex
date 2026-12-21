"""Unified updater: base rule sets, extra sources and IOC feeds.

``vindex update`` uses this module to refresh everything in one run:

* the official YARA, SigmaHQ and Hayabusa-rules archives;
* additional repositories declared under ``update.sources`` (Sigma, YARA or
  IOC lists), so teams can add their own intel without forking Vindex;
* the IOC feeds listed under ``update.feeds``.

Every source is installed into a predictable directory (``rules/external/extra/...`` or
``rules/external/iocs/...``) that can be added to the scan configuration as-is.
"""

from __future__ import annotations

import fnmatch
import json
import shutil
import tarfile
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path

from rich.console import Console

from vindex.config import SourceConfig, VindexSettings, standard_sources
from vindex.exceptions import VindexError
from vindex.ioc.feeds import (
    FEEDS,
    IOCType,
    fetch_url_text,
    parse_text,
    update_feed,
    write_csv,
)
from vindex.ioc.loader import IOCLoader
from vindex.rules.updater import RuleUpdater

_console = Console()

RULE_PATTERNS = {
    "sigma": ("**/*.yml", "**/*.yaml"),
    "yara": ("**/*.yar", "**/*.yara"),
}
RULE_SUFFIXES = {
    "sigma": (".yml", ".yaml"),
    "yara": (".yar", ".yara"),
}
IOC_PARSERS = (
    "auto",
    "urls",
    "domains",
    "plain_ip",
    "cidr",
    "mixed",
    "hosts",
    "user_agents",
    "regex_list",
    "spamhaus_drop",
    "csv",
    "csv_first_column",
    "misp",
    "stix",
    "urlhaus",
    "threatfox",
    "tweetfeed",
    "c2intel",
    "openphish",
    "feodo",
)

# Automated replaces every owned destination with the freshly downloaded tree
# (see ``UpdateRunner.install_root``). This list skips specific files that are
# valid but produce only noise on generic content (for example the "Big_Numbers"
# hex-run helpers in the YARA-Rules crypto set, which match most CSS/JS/JSON).
# Paths are matched against the installed path and the file name.
RULE_DENYLIST: tuple[str, ...] = (
    "**/crypto_signatures.yar",
    "**/Javascript_exploit_and_obfuscation.yar",
)


@dataclass
class UpdateResult:
    """Outcome of updating one base set, source or feed."""

    name: str
    kind: str
    path: Path | None = None
    count: int = 0
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None


class UpdateRunner:
    """Runs ``vindex update`` against a settings object."""

    def __init__(self, settings: VindexSettings) -> None:
        self.settings = settings
        self.rule_updater = RuleUpdater()

    # -- public -------------------------------------------------------------

    def run(self, only: str = "all", auth_key: str | None = None) -> list[UpdateResult]:
        """Update the selected groups: ``base``, ``sources``, ``feeds`` or ``all``."""

        if only not in ("all", "base", "sources", "feeds", "emergency"):
            raise VindexError(
                "--only must be one of: base, sources, feeds, emergency, all"
            )

        results: list[UpdateResult] = []
        if only in ("all", "base"):
            results.extend(self._update_base())
        if only in ("all", "sources", "emergency"):
            results.extend(self._update_sources())
        if only in ("all", "feeds", "emergency"):
            results.extend(self._update_feeds(auth_key))
        if only in ("all", "sources", "emergency"):
            removed = self.prune_installed()
            if removed:
                results.append(
                    UpdateResult(
                        "prune", "rules", None, len(removed), None
                    )
                )
        return results

    # -- base sets ----------------------------------------------------------

    def _update_base(self) -> list[UpdateResult]:
        config = self.settings.update
        results: list[UpdateResult] = []

        try:
            yara_url = config.yara_url or RuleUpdater.DEFAULT_YARA_URL
            _console.print(f"[dim]download rules yara-base da {yara_url}[/dim]")
            path = self.rule_updater.update_yara(
                source_url=yara_url, dest_dir=config.yara_dest
            )
            results.append(UpdateResult("yara-base", "yara", path, _count_rules(path, "yara")))
        except Exception as exc:
            results.append(UpdateResult("yara-base", "yara", error=str(exc)))

        try:
            sigma_url = config.sigma_url or RuleUpdater.DEFAULT_SIGMA_URL
            _console.print(f"[dim]download rules sigma-base da {sigma_url}[/dim]")
            path = self.rule_updater.update_sigma(
                source_url=sigma_url, dest_dir=config.sigma_dest
            )
            results.append(
                UpdateResult("sigma-base", "sigma", path, _count_rules(path, "sigma"))
            )
        except Exception as exc:
            results.append(UpdateResult("sigma-base", "sigma", error=str(exc)))

        try:
            hayabusa_url = config.hayabusa_url or RuleUpdater.DEFAULT_HAYABUSA_URL
            _console.print(f"[dim]download rules hayabusa-base da {hayabusa_url}[/dim]")
            path = self.rule_updater.update_hayabusa(
                source_url=hayabusa_url, dest_dir=config.hayabusa_dest
            )
            results.append(
                UpdateResult(
                    "hayabusa-base", "sigma", path, _count_rules(path, "sigma")
                )
            )
        except Exception as exc:
            results.append(UpdateResult("hayabusa-base", "sigma", error=str(exc)))

        return results

    # -- additional sources -------------------------------------------------

    def sources(self) -> list[SourceConfig]:
        """Configured sources: the standard public set plus user additions."""

        merged: dict[str, SourceConfig] = {}
        if self.settings.update.standard_sources:
            for source in standard_sources():
                merged[source.name] = source
        for source in self.settings.update.sources:
            merged[source.name] = source
        return list(merged.values())

    def _update_sources(self) -> list[UpdateResult]:
        results: list[UpdateResult] = []
        for source in self.sources():
            if not source.enabled:
                continue
            try:
                kind = self._guess_kind(source)
                if kind in ("sigma", "yara"):
                    results.append(self._install_rules(source, kind))
                else:
                    results.append(self._install_iocs(source))
            except Exception as exc:
                results.append(UpdateResult(source.name, source.kind, error=str(exc)))
        return results

    def _guess_kind(self, source: SourceConfig) -> str:
        kind = source.kind.lower()
        if kind in ("sigma", "yara", "ioc"):
            return kind
        if kind != "auto":
            raise VindexError(f"Unknown source kind {source.kind!r} for {source.name}")

        path = source.url.split("?", 1)[0].lower()
        if path.endswith((".yml", ".yaml")):
            return "sigma"
        if path.endswith((".yar", ".yara")):
            return "yara"
        if path.endswith((".csv", ".json", ".txt", ".misp", ".stix")):
            return "ioc"
        if path.endswith((".zip", ".tar", ".tar.gz", ".tgz")):
            if source.include:
                joined = " ".join(source.include).lower()
                if "yara" in joined or ".yar" in joined:
                    return "yara"
                if "sigma" in joined or ".yml" in joined:
                    return "sigma"
            if "yara" in source.url.lower():
                return "yara"
            if "sigma" in source.url.lower():
                return "sigma"
            raise VindexError(
                f"Cannot infer the kind of archive source {source.name!r}; set kind: sigma|yara"
            )
        raise VindexError(
            f"Cannot infer the kind of source {source.name!r}; set kind: sigma|yara|ioc"
        )

    def _install_rules(self, source: SourceConfig, kind: str) -> UpdateResult:
        _console.print(f"[dim]download rules {source.name} da {source.url}[/dim]")
        base = Path(self.settings.update.extra_rules_dir) / kind / source.name
        destination = Path(source.dest) if source.dest else base
        # Owned destinations are replaced atomically so a re-update never leaves
        # stale or duplicated trees; user-provided destinations are merged.
        replace = source.dest is None
        target_root = (
            destination.with_name(destination.name + ".new") if replace else destination
        )
        if replace and target_root.exists():
            shutil.rmtree(target_root)
        target_root.mkdir(parents=True, exist_ok=True)

        patterns = tuple(source.include) or RULE_PATTERNS[kind]
        suffixes = RULE_SUFFIXES[kind]

        with tempfile.TemporaryDirectory(prefix="vindex-update-") as tmp:
            tmp_path = Path(tmp)
            archive = tmp_path / "download"
            self.rule_updater.download_file(source.url, archive)

            extracted = tmp_path / "extracted"
            extracted.mkdir()
            root = extracted
            if zipfile.is_zipfile(archive):
                with zipfile.ZipFile(archive) as handle:
                    _check_archive_members(handle.namelist(), extracted)
                    handle.extractall(extracted)
            elif tarfile.is_tarfile(archive):
                with tarfile.open(archive) as handle:
                    _check_archive_members(handle.getnames(), extracted)
                    handle.extractall(extracted)
            else:
                # A single rule file, not an archive.
                suffix = next((s for s in suffixes if source.url.lower().endswith(s)), suffixes[0])
                target = target_root / f"{source.name}{suffix}"
                shutil.copyfile(archive, target)
                if replace:
                    _replace_directory(target_root, destination)
                return UpdateResult(source.name, kind, destination, 1)

            # Strip the single top-level directory created by GitHub archives
            # (for example "rules-master/") so installed paths stay short.
            children = [item for item in root.iterdir() if item.is_dir()]
            root_files = [item for item in root.iterdir() if item.is_file()]
            if len(children) == 1 and not root_files:
                root = children[0]

            files = [
                path
                for path in root.rglob("*")
                if path.is_file()
                and path.suffix.lower() in suffixes
                and _matches_any(path.relative_to(root).as_posix(), patterns)
                and not _matches_any(path.relative_to(root).as_posix(), RULE_DENYLIST)
                and not _matches_any(path.name, RULE_DENYLIST)
            ]
            if not files:
                raise VindexError(
                    f"Source {source.name!r}: no {kind} rules matched {list(patterns)}"
                )

            for path in files:
                relative = path.relative_to(root)
                target = target_root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, target)

        if replace:
            if destination.exists():
                shutil.rmtree(destination)
            target_root.rename(destination)

        return UpdateResult(source.name, kind, destination, len(files))

    def prune_installed(self) -> list[Path]:
        """Drop denylisted files from installs created by older versions."""

        removed: list[Path] = []
        for name in ("yara", "sigma"):
            root = Path(self.settings.update.extra_rules_dir) / name
            if not root.exists():
                continue
            for path in sorted(root.rglob("*")):
                if not path.is_file():
                    continue
                relative = path.relative_to(root).as_posix()
                if _matches_any(relative, RULE_DENYLIST) or _matches_any(
                    path.name, RULE_DENYLIST
                ):
                    try:
                        path.unlink()
                        removed.append(path)
                    except OSError:
                        pass
        return removed

    def _install_iocs(self, source: SourceConfig) -> UpdateResult:
        _console.print(f"[dim]download rules {source.name} da {source.url}[/dim]")
        text = fetch_url_text(source.url, label=source.name)
        parser = source.parser or "auto"
        if parser not in IOC_PARSERS:
            raise VindexError(
                f"Unknown IOC parser {parser!r}. Available: {', '.join(IOC_PARSERS)}"
            )
        if parser == "auto":
            parser = _detect_ioc_format(source.url, text)

        destination = (
            Path(source.dest)
            if source.dest
            else Path(self.settings.update.ioc_dir) / f"{source.name}.csv"
        )
        if destination.suffix.lower() != ".csv":
            destination = destination / f"{source.name}.csv"

        if parser in ("misp", "stix"):
            entries = _parse_structured(source, text, parser)
        else:
            entries = parse_text(
                parser,
                text,
                name=source.name,
                tags=source.tags,
                severity=source.severity,
            )
        write_csv(entries, destination)
        return UpdateResult(source.name, "ioc", destination, len(entries))

    # -- built-in feeds -----------------------------------------------------

    def _update_feeds(self, auth_key: str | None) -> list[UpdateResult]:
        results: list[UpdateResult] = []
        for name in self.settings.update.feeds:
            if name not in FEEDS:
                results.append(
                    UpdateResult(
                        name,
                        "feed",
                        error=f"Unknown feed {name!r}; run `vindex update --list`",
                    )
                )
                continue
            spec = FEEDS[name]
            _console.print(f"[dim]download rules {name} da {spec.url}[/dim]")
            try:
                path, count = update_feed(
                    name, self.settings.update.ioc_dir, auth_key=auth_key
                )
                results.append(UpdateResult(name, "feed", path, count))
            except Exception as exc:
                results.append(UpdateResult(name, "feed", error=str(exc)))
        return results


def _check_archive_members(names: list[str], destination: Path) -> None:
    """Reject absolute paths and ``..`` entries (zip-slip protection)."""

    root = destination.resolve()
    for name in names:
        target = (destination / name).resolve()
        if not target.is_relative_to(root):
            raise VindexError(f"Archive member escapes the destination: {name}")


def _replace_directory(source: Path, destination: Path) -> None:
    """Replace ``destination`` with ``source`` in one step."""

    if destination.exists():
        shutil.rmtree(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    source.rename(destination)


def _matches_any(path: str, patterns: tuple[str, ...]) -> bool:
    return any(
        fnmatch.fnmatch(path, pattern) or fnmatch.fnmatch(Path(path).name, pattern)
        for pattern in patterns
    )


def _count_rules(path: Path, kind: str) -> int:
    suffixes = RULE_SUFFIXES[kind]
    if path.is_file():
        return 1
    return sum(1 for item in path.rglob("*") if item.is_file() and item.suffix.lower() in suffixes)


def _detect_ioc_format(url: str, text: str) -> str:
    """Best-effort parser selection for a custom source."""

    stripped = text.lstrip()
    if stripped.startswith(("{", "[")):
        try:
            data = json.loads(stripped)
        except ValueError:
            data = None
        if isinstance(data, dict) and (
            data.get("type") == "bundle" or "objects" in data
        ):
            return "stix"
        return "misp"

    lines = [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    sample = lines[:50]
    if not sample:
        raise VindexError(f"Cannot detect IOC format for {url}: empty file")
    if all(line.lower().startswith(("http://", "https://")) for line in sample):
        return "urls"
    if "," in sample[0] and "value" in sample[0].lower():
        return "csv"
    if all(_looks_like_network(line) for line in sample):
        return "cidr"
    if all(_looks_like_ip(line) for line in sample):
        return "plain_ip"

    from vindex.ioc.feeds import _classify_token

    kinds = {_classify_token(line.split(";")[0].split()[0]) for line in sample}
    if kinds == {IOCType.DOMAIN}:
        return "domains"
    if kinds == {IOCType.URL}:
        return "urls"
    return "mixed"


def _looks_like_ip(value: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(value.split()[0])
    except ValueError:
        return False
    return True


def _looks_like_network(value: str) -> bool:
    import ipaddress

    token = value.split()[0]
    if "/" not in token:
        return False
    try:
        ipaddress.ip_network(token, strict=False)
    except ValueError:
        return False
    return True


def _parse_structured(source: SourceConfig, text: str, parser: str):
    with tempfile.TemporaryDirectory(prefix="vindex-ioc-") as tmp:
        suffix = ".json" if parser == "misp" else ".stix"
        path = Path(tmp) / f"{source.name}{suffix}"
        path.write_text(text, encoding="utf-8")
        entries = (
            IOCLoader.load_misp_json(path)
            if parser == "misp"
            else IOCLoader.load_stix2(path)
        )
    for entry in entries:
        entry.tags = [*source.tags, *entry.tags]
        entry.severity = source.severity
    return entries
