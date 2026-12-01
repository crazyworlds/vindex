"""File-system scanner: YARA, file hashes, filenames and IOC matching."""

from __future__ import annotations

import asyncio
import hashlib
from collections.abc import Iterator
from pathlib import Path

from vindex.config import VindexSettings
from vindex.core.paths import expand_paths
from vindex.exceptions import VindexError
from vindex.ioc.matcher import IOCMatcher
from vindex.models import RuleMatch, ScanResult
from vindex.rules.yara_engine import YaraCompiledRule

_CHUNK = 1_048_576
_OVERLAP = 512
_SEVERITIES = {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
_HASH_TYPES = ("hash_md5", "hash_sha1", "hash_sha256")


class FileScanner:
    """Scans files with YARA rules, file hashes, names and IOC indicators."""

    def __init__(
        self,
        settings: VindexSettings,
        yara_rules: list[YaraCompiledRule],
        ioc_matcher: IOCMatcher | None,
    ) -> None:
        self.settings = settings
        self.yara_rules = yara_rules
        self.ioc_matcher = ioc_matcher
        self.config = settings.files

    async def scan(self) -> list[ScanResult]:
        if not self.config.paths:
            raise VindexError(
                "The files module is enabled but files.paths is empty. "
                "Set files.paths or use --files PATH."
            )

        paths = list(
            expand_paths(
                self.config.paths,
                exclude=self.config.exclude,
                follow_symlinks=self.config.follow_symlinks,
            )
        )
        semaphore = asyncio.Semaphore(max(1, self.settings.scan.max_workers))

        async def _one(path: Path) -> tuple[list[RuleMatch], str | None]:
            async with semaphore:
                return await asyncio.to_thread(self._scan_file, path)

        raw = await asyncio.gather(*(_one(path) for path in paths))
        matches: list[RuleMatch] = []
        errors: list[str] = []
        for found, error in raw:
            matches.extend(found)
            if error:
                errors.append(error)

        return [
            ScanResult(
                table="files",
                schema=None,
                rows_scanned=len(paths),
                matches=matches,
                errors=errors,
            )
        ]

    # -- per file -----------------------------------------------------------

    def _scan_file(self, path: Path) -> tuple[list[RuleMatch], str | None]:
        try:
            stat = path.stat()
            if self.config.max_file_size and stat.st_size > self.config.max_file_size:
                return [], None
            data = path.read_bytes()
        except OSError as exc:
            return [], f"{path}: {exc}"

        sha256 = hashlib.sha256(data).hexdigest()
        md5 = hashlib.md5(data).hexdigest()
        sha1 = hashlib.sha1(data).hexdigest()
        matches: list[RuleMatch] = []

        if self.yara_rules:
            matches.extend(self._match_yara(path, data, sha256))
        if self.ioc_matcher is not None:
            matches.extend(
                self._match_iocs(path, data, sha256, md5, sha1)
            )
        return matches, None

    def _match_yara(
        self, path: Path, data: bytes, sha256: str
    ) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        for rule in self.yara_rules:
            try:
                hits = rule.match(data)
            except Exception:
                continue
            for hit in hits:
                tags = [str(tag) for tag in (getattr(hit, "tags", None) or [])]
                severity = next(
                    (tag.upper() for tag in tags if tag.upper() in _SEVERITIES),
                    "MEDIUM",
                )
                strings = [
                    str(getattr(item, "identifier", item))
                    for item in (getattr(hit, "strings", None) or [])
                ][:20]
                matches.append(
                    RuleMatch(
                        rule_id=rule.rule_id,
                        rule_type="YARA",
                        rule_name=str(getattr(hit, "rule", "unknown")),
                        severity=severity,
                        tags=tags,
                        meta={
                            "module": "files",
                            "source": rule.source_path,
                            "file": str(path),
                            "size": len(data),
                            "sha256": sha256,
                            "strings": strings,
                        },
                        matched_data={
                            "file": str(path),
                            "sha256": sha256,
                            "strings": strings,
                        },
                        row_pk=sha256,
                        table=str(path),
                    )
                )
        return matches

    def _match_iocs(
        self,
        path: Path,
        data: bytes,
        sha256: str,
        md5: str,
        sha1: str,
    ) -> list[RuleMatch]:
        assert self.ioc_matcher is not None
        matches: list[RuleMatch] = []
        seen: set[str] = set()

        if self.config.hash_matching:
            digest_row = {"sha256": sha256, "sha1": sha1, "md5": md5}
            for match in self.ioc_matcher.match_row(
                digest_row, list(digest_row)
            ):
                if match.rule_id in seen:
                    continue
                seen.add(match.rule_id)
                self._tag(match, path, sha256, "hash")
                matches.append(match)

        if not self.config.ioc_matching:
            return matches

        row = {"path": str(path), "filename": path.name}
        for match in self.ioc_matcher.match_row(row, list(row)):
            if match.rule_id in seen:
                continue
            seen.add(match.rule_id)
            self._tag(match, path, sha256, "filename")
            matches.append(match)

        text = data.decode("utf-8", errors="ignore")
        for chunk in _chunks(text):
            for match in self.ioc_matcher.match_row({"content": chunk}, ["content"]):
                if match.rule_id in seen:
                    continue
                seen.add(match.rule_id)
                self._tag(match, path, sha256, "content")
                matches.append(match)
        return matches

    @staticmethod
    def _tag(match: RuleMatch, path: Path, sha256: str, where: str) -> None:
        match.table = str(path)
        match.row_pk = sha256
        match.meta["module"] = "files"
        match.meta["file"] = str(path)
        match.meta["match_location"] = where
        match.matched_data = {
            "file": str(path),
            "sha256": sha256,
        }


def _chunks(text: str) -> Iterator[str]:
    if not text:
        return
    if len(text) <= _CHUNK:
        yield text
        return
    start = 0
    while start < len(text):
        end = min(start + _CHUNK, len(text))
        yield text[start:end]
        if end == len(text):
            break
        start = end - _OVERLAP
