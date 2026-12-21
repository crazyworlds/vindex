"""Rule-set version fingerprinting for scan-result caching.

The ``rules_version`` is a content digest of everything that can influence a
scan result besides the file content itself: the rule files loaded for the
enabled modules, the loaded IOC corpus (and allowlist) and rule-relevant
settings. When the executable version, this digest and a file's SHA-256 all
match a previous scan, scanning the same file again would produce the same
findings, so the scan result can be reused.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any


def _ioc_signature(entry: Any) -> tuple[str, ...]:
    tags = ",".join(str(tag) for tag in (getattr(entry, "tags", None) or []))
    meta = json.dumps(
        getattr(entry, "meta", None) or {}, sort_keys=True, default=str
    )
    return (
        str(getattr(entry, "type", "")),
        str(getattr(entry, "value", "")),
        str(getattr(entry, "severity", "")),
        tags,
        str(getattr(entry, "source", "")),
        meta,
    )


def compute_rules_version(
    rule_files: Iterable[Path],
    *,
    config: Any = None,
    iocs: Iterable[Any] = (),
    allowlist: Iterable[Any] = (),
) -> str:
    """Return a stable SHA-256 hex digest of the active rules and IOCs."""

    digest = hashlib.sha256()
    digest.update(b"vindex-rules-v1\0")
    if config is not None:
        digest.update(json.dumps(config, sort_keys=True, default=str).encode("utf-8"))
    digest.update(b"\0files\0")
    for path in sorted({Path(p) for p in rule_files}, key=lambda p: str(p)):
        digest.update(str(path).encode("utf-8"))
        digest.update(b"\0")
        try:
            digest.update(path.read_bytes())
        except OSError:
            digest.update(b"<missing>")
        digest.update(b"\0")
    for label, entries in (("iocs", iocs), ("allowlist", allowlist)):
        digest.update(b"\0" + label.encode("utf-8") + b"\0")
        for signature in sorted(_ioc_signature(entry) for entry in entries):
            digest.update("\0".join(signature).encode("utf-8", errors="replace"))
            digest.update(b"\0")
    return digest.hexdigest()
