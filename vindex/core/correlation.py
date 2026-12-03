"""Cross-module correlation between database content and scanned files.

Rules detect two halves of the same artifact:

* the database references a script path (``upload_and_references.py``)
* the file scan sees that script, with or without a YARA hit

Joined together they answer the question a reviewer actually asks: *is the
script the database points at really there, and is it malicious?* The join is
done after both modules finish, because a row rule cannot see the filesystem
and a file rule cannot see the database.
"""

from __future__ import annotations

import posixpath
from pathlib import Path
from typing import Any

from vindex.models import RuleMatch, ScanResult

_REFERENCE_RULE = "python:db:upload_and_references"
_REFERENCE_KIND = "script_referenced_in_upload_dir"


def _db_references(results: list[ScanResult]) -> dict[str, dict[str, Any]]:
    """Map normalized script path -> first evidence row from the database."""

    references: dict[str, dict[str, Any]] = {}
    for result in results:
        for match in result.matches:
            if match.rule_id != _REFERENCE_RULE:
                continue
            findings = (match.matched_data or {}).get("findings") or []
            for finding in findings:
                if not isinstance(finding, dict):
                    continue
                if finding.get("kind") != _REFERENCE_KIND:
                    continue
                raw = str(finding.get("snippet") or "").strip()
                if not raw:
                    continue
                path = _normalize(raw)
                if path and path not in references:
                    references[path] = {
                        "path": path,
                        "table": match.table,
                        "row_pk": match.row_pk,
                        "column": finding.get("column"),
                    }
    return references


def _normalize(raw: str) -> str:
    candidate = raw.strip().strip("'\"<>()[],;")
    candidate = candidate.split("?", 1)[0].split("#", 1)[0]
    candidate = candidate.replace("\\", "/").lstrip("/")
    candidate = posixpath.normpath(candidate) if candidate else ""
    if not candidate or candidate.startswith(".."):
        return ""
    return candidate


def _file_evidence(results: list[ScanResult]) -> dict[str, list[RuleMatch]]:
    """Group file matches by file name for basename comparison."""

    by_name: dict[str, list[RuleMatch]] = {}
    for result in results:
        for match in result.matches:
            if match.meta.get("module") != "files":
                continue
            file_path = str(match.meta.get("file") or match.table or "")
            if not file_path:
                continue
            by_name.setdefault(Path(file_path).name.lower(), []).append(match)
    return by_name


def _resolve_on_disk(path: str, roots: list[str]) -> str | None:
    for root in roots:
        base = Path(root).expanduser()
        probe = base / path if base.is_dir() else base.parent / path
        try:
            if probe.is_file():
                return str(probe)
        except OSError:  # pragma: no cover - unreadable mount
            continue
        # The reference may be relative to a nested web root (public_html).
        if base.is_dir():
            try:
                for child in base.iterdir():
                    candidate = child / path
                    if candidate.is_file():
                        return str(candidate)
            except OSError:
                continue
    return None


def correlate_db_files(
    results: list[ScanResult], settings: Any
) -> ScanResult | None:
    """Join DB script references with file-scan evidence."""

    references = _db_references(results)
    if not references:
        return None

    file_matches = _file_evidence(results)
    roots = [str(path) for path in getattr(settings.files, "paths", []) or []]
    matches: list[RuleMatch] = []

    for path, evidence in references.items():
        basename = Path(path).name.lower()
        hits = file_matches.get(basename, [])
        on_disk = _resolve_on_disk(path, roots) if roots else None

        if hits:
            yara_hits = [hit for hit in hits if hit.rule_type == "YARA"]
            match = _correlation_match(
                path,
                evidence,
                severity="CRITICAL" if yara_hits else "HIGH",
                kind="db_reference_to_scanned_file",
                detail=(
                    f"file scanned and matched {yara_hits[0].rule_name}"
                    if yara_hits
                    else "file was scanned (no YARA hit)"
                ),
                extra={"file": hits[0].meta.get("file") or hits[0].table},
            )
            matches.append(match)
        elif on_disk:
            matches.append(
                _correlation_match(
                    path,
                    evidence,
                    severity="MEDIUM",
                    kind="db_reference_file_exists",
                    detail="referenced script exists on disk",
                    extra={"file": on_disk},
                )
            )
        else:
            matches.append(
                _correlation_match(
                    path,
                    evidence,
                    severity="LOW",
                    kind="db_reference_orphan",
                    detail="referenced script not found in the scanned paths",
                    extra={},
                )
            )

    if not matches:
        return None
    return ScanResult(table="correlation", schema=None, rows_scanned=0, matches=matches)


def _correlation_match(
    path: str,
    evidence: dict[str, Any],
    severity: str,
    kind: str,
    detail: str,
    extra: dict[str, Any],
) -> RuleMatch:
    return RuleMatch(
        rule_id=f"correlation:{kind}",
        rule_type="CORRELATION",
        rule_name="Database reference joined with file scan",
        severity=severity,
        tags=["correlation", "attack.persistence", "attack.t1505.003"],
        meta={
            "kind": kind,
            "path": path,
            "db_table": evidence.get("table"),
            "db_column": evidence.get("column"),
            **extra,
        },
        matched_data={
            "path": path,
            "detail": detail,
            "db_table": evidence.get("table"),
            "db_row": evidence.get("row_pk"),
            "file": extra.get("file"),
        },
        row_pk=evidence.get("row_pk"),
        table=f"correlation:{path}",
    )
