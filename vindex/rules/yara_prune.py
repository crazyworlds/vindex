"""Drop noisy helper rules from the compiled YARA set.

The public YARA-Rules repository ships helpers that match nearly every JSON,
CSS, minified JS or PDF file (long hex runs, base64 alphabet tables, PDF trailer
quirks). They are dropped before rendering so they cost nothing at scan time.
"""

from __future__ import annotations

import hashlib
import re

_DEFAULTS = (
    # Big_Numbers0..N: regex for 20/32/48/64/128 hex chars, matches every hash,
    # UUID and minified asset.
    re.compile(r"(?m)^\s*(?:private\s+|global\s+)?rule\s+Big_Numbers\d*[\s:]"),
    re.compile(r"(?m)^\s*(?:private\s+|global\s+)?rule\s+possible_includes_base64_packed_functions[\s:]"),
    re.compile(r"(?m)^\s*(?:private\s+|global\s+)?rule\s+invalid_trailer_structure[\s:]"),
    re.compile(r"(?m)^\s*(?:private\s+|global\s+)?rule\s+multiple_versions[\s:]"),
    # Bare keyword rules: they fire on any mention of the word ("powershell",
    # "php_uname()", an upload form) and are not detections on their own.
    re.compile(r"(?m)^\s*(?:private\s+|global\s+)?rule\s+powershell[\s:]"),
    re.compile(r"(?m)^\s*(?:private\s+|global\s+)?rule\s+php_uname[\s:]"),
    re.compile(r"(?m)^\s*(?:private\s+|global\s+)?rule\s+html_upload[\s:]"),
    # Scoring fragments from the Email/Capabilities sets: meant to be combined
    # with other conditions ("has URLs", "has no attachments"), so standalone
    # they match ordinary mailer code and logs.
    re.compile(r"(?m)^\s*(?:private\s+|global\s+)?rule\s+with_urls[\s:]"),
    re.compile(r"(?m)^\s*(?:private\s+|global\s+)?rule\s+without_attachments[\s:]"),
    re.compile(r"(?m)^\s*(?:private\s+|global\s+)?rule\s+without_images[\s:]"),
    re.compile(r"(?m)^\s*(?:private\s+|global\s+)?rule\s+network_smtp_raw[\s:]"),
    re.compile(r"(?m)^\s*(?:private\s+|global\s+)?rule\s+with_images[\s:]"),
    # A 4-character string ("wyle") under an ``any of them`` condition matches
    # random JPEG bytes. WarpStrings and the Warp roll-up rule are removed; the
    # PE-based WarpCode signature stays active on executables.
    re.compile(r"(?m)^\s*(?:private\s+|global\s+)?rule\s+WarpStrings[\s:]"),
    re.compile(r"(?m)^\s*(?:private\s+|global\s+)?rule\s+Warp[\s:]"),
    # Any PHP mailer containing "/usr/bin/php" is not malware.
    re.compile(r"(?m)^\s*(?:private\s+|global\s+)?rule\s+PM_Email_Sent_By_PHP_Script[\s:]"),
    # PDF structural heuristics: the first matches any PDF combining two common
    # stream filters (/Filter [ /ASCII85Decode /FlateDecode ]), the second
    # matches ordinary PDFs with links because "/Action", "/OpenAction" and
    # "/F " are ubiquitous tokens.
    re.compile(r"(?m)^\s*(?:private\s+|global\s+)?rule\s+multiple_filtering[\s:]"),
    re.compile(r"(?m)^\s*(?:private\s+|global\s+)?rule\s+suspicious_launch_action[\s:]"),
    # "Rar!" at offset 0 plus any ".js" substring in the archive bytes also
    # matches .json names, legitimate scripts and compressed data.
    re.compile(r"(?m)^\s*(?:private\s+|global\s+)?rule\s+rar_with_js[\s:]"),
    # Bare 6-9 byte x86 shellcode opcode patterns; without document context
    # they match random bytes inside compressed PDF streams.
    re.compile(r"(?m)^\s*(?:private\s+|global\s+)?rule\s+maldoc_indirect_function_call_3[\s:]"),
    re.compile(r"(?m)^\s*(?:private\s+|global\s+)?rule\s+maldoc_getEIP_method_1[\s:]"),
    # PDF cross-reference heuristic: almost every ordinary PDF matches because
    # the first xref entry is not literally formatted as "65535 f" on one line.
    re.compile(r"(?m)^\s*(?:private\s+|global\s+)?rule\s+invalid_xref_numbers[\s:]"),
)


def prune_fingerprint() -> str:
    """Stable identifier for the active prune list, used in cache keys."""

    payload = "\n".join(pattern.pattern for pattern in _DEFAULTS)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _strip_rules(source: str) -> str:
    """Remove matched rules (with their bodies) from a YARA file."""

    text = source
    for pattern in _DEFAULTS:
        while (match := pattern.search(text)) is not None:
            brace = text.find("{", match.end())
            if brace == -1:
                text = text[: match.start()]
                break
            depth = 0
            end = brace
            for index in range(brace, len(text)):
                char = text[index]
                if char == "{":
                    depth += 1
                elif char == "}":
                    depth -= 1
                    if depth == 0:
                        end = index + 1
                        break
            line_end = text.find("\n", end)
            if line_end == -1:
                line_end = end
            text = text[: match.start()] + text[line_end:]
    return text


def drop_noise_rules(text: str) -> str:
    """Return ``text`` with the noisy helper rules removed."""

    return _strip_rules(text)
