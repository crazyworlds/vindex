"""Generic code-in-database detections (any table, any text column).

Covers the code families that show up in compromised CMS databases,
independently of any specific CVE:

* obfuscation (decoder chains, char/hex/url escaping, variable functions)
* execution primitives (system/exec/assert/callbacks fed by request input)
* other malicious code (known web shell names, upload handlers, miners, hidden
  iframes, reverse-socket helpers)
* compiled code / binaries stored as text (ELF, PE, Java class magic)
* base64 blobs, decoded once and re-checked for PHP tags and execution
  primitives, so a benign serialized config is kept at LOW
* PHP serialized objects and known deserialization gadget classes

Snippets are kept short and only from the matching column, so the report shows
the evidence without copying the whole row.
"""

from __future__ import annotations

import base64
import binascii
import gzip
import math
import re
from typing import Any

from vindex.models import RuleMatch

MAX_CELL_LENGTH = 200_000
MAX_BLOBS_PER_CELL = 50
MAX_XOR_PER_CELL = 3
SNIPPET = 160

_FLAGS = re.IGNORECASE

# (kind, category, severity, pattern)
_TEXT_PATTERNS: list[tuple[str, str, str, str]] = [
    # -- obfuscation -------------------------------------------------------
    (
        "eval_decoded_payload",
        "obfuscated",
        "HIGH",
        r"eval\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13|strrev|rawurldecode|urldecode)\s*\(",
    ),
    (
        "decode_chain",
        "obfuscated",
        "HIGH",
        r"(gzinflate|gzuncompress|str_rot13)\s*\(\s*base64_decode",
    ),
    (
        "chr_concatenation",
        "obfuscated",
        "MEDIUM",
        r"(?:chr\(\s*\d+\s*\)\s*\.\s*){3,}chr\(\s*\d+\s*\)",
    ),
    ("variable_function", "obfuscated", "MEDIUM", r"\$\{\s*'[a-z_]+'\s*\}"),
    ("hex_escaped_string", "obfuscated", "MEDIUM", r"(?:\\x[0-9a-f]{2}){8,}"),
    ("url_escaped_string", "obfuscated", "MEDIUM", r"(?:%[0-9a-f]{2}){12,}"),
    ("create_function", "obfuscated", "MEDIUM", r"create_function\s*\("),
    # -- execution primitives ---------------------------------------------
    (
        "eval_request_input",
        "exec",
        "CRITICAL",
        r"eval\s*\(\s*\$_(POST|GET|REQUEST|COOKIE|FILES|SERVER)",
    ),
    ("assert_request_input", "exec", "CRITICAL", r"assert\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)"),
    (
        "callback_request_input",
        "exec",
        "CRITICAL",
        r"call_user_func(?:_array)?\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)",
    ),
    ("backtick_request_input", "exec", "CRITICAL", r"`\s*\$_(POST|GET|REQUEST|COOKIE)"),
    (
        "shell_exec_call",
        "exec",
        "HIGH",
        r"\b(system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(\s*[\$'\"`]",
    ),
    ("preg_replace_eval_modifier", "exec", "HIGH", r"preg_replace\s*\(\s*['\"][^'\"]*/e['\"]"),
    (
        "shell_command_line",
        "exec",
        "HIGH",
        r"(?:/bin/(?:ba)?sh|cmd\.exe|powershell(?:\.exe)?)\s+(?:-c|-e|-enc|/c)\b",
    ),
    # -- other languages (ASP/JSP/Python/Node/Perl/Ruby) -------------------
    (
        "asp_execute_request",
        "exec",
        "CRITICAL",
        r"(?:eval|execute|executeglobal)\s*\(?\s*request(?:\.item)?\s*\(",
    ),
    (
        "asp_wscript_shell",
        "exec",
        "HIGH",
        r"wscript\.shell|shell\.application|\.run\s*\(\s*request",
    ),
    (
        "jsp_runtime_exec",
        "exec",
        "HIGH",
        r"runtime\.getruntime\(\)\.exec\s*\(|new\s+processbuilder\s*\(",
    ),
    (
        "jsp_request_to_exec",
        "exec",
        "CRITICAL",
        r"getparameter\s*\([^)]{0,80}\)[^;]{0,120}(?:exec|processbuilder)",
    ),
    (
        "python_exec_input",
        "exec",
        "CRITICAL",
        r"(?:os\.system|os\.popen|subprocess\.(?:call|run|popen|check_output)|eval|exec)\s*\(\s*(?:request\.|input\(|sys\.argv)",
    ),
    (
        "python_base64_exec",
        "obfuscated",
        "HIGH",
        r"exec\s*\(\s*(?:base64\.b64decode|zlib\.decompress|codecs\.decode)\s*\(",
    ),
    (
        "node_child_process",
        "exec",
        "HIGH",
        r"child_process\b.{0,80}\.(?:exec|spawn|execsync|spawnsync)\s*\(|require\s*\(\s*['\"]child_process['\"]",
    ),
    ("node_eval_buffer", "obfuscated", "HIGH", r"eval\s*\(\s*(?:buffer\.from|atob|unescape)\s*\("),
    (
        "perl_eval_decode",
        "obfuscated",
        "HIGH",
        r"eval\s*\(?\s*(?:decode_base64|pack\s*\(\s*['\"]H)",
    ),
    ("perl_backtick_request", "exec", "CRITICAL", r"`[^`]{0,80}\$(?:q|cgi|form)->param"),
    ("ruby_eval_params", "exec", "CRITICAL", r"(?:eval|system|`)\s*\(?\s*params\["),
    # -- other malicious code ---------------------------------------------
    (
        "webshell_signature",
        "malicious",
        "CRITICAL",
        r"(?:^|[^a-z0-9])(?:c99|r57|wso)(?:shell)?(?:[^a-z0-9]|$)|"
        r"\b(?:b374k|indoxploit|filesman|weevely|p0wny|1n73ction|alfa\s*shell)\b",
    ),
    ("upload_move_request_file", "malicious", "CRITICAL", r"move_uploaded_file\s*\(\s*\$_FILES"),
    ("reverse_socket_helper", "malicious", "HIGH", r"(?:fsockopen|stream_socket_client)\s*\("),
    ("cryptominer", "malicious", "HIGH", r"\b(?:xmrig|coinhive|cryptonight|stratum\+tcp)\b"),
    (
        "hidden_iframe",
        "malicious",
        "HIGH",
        r"<iframe[^>]*(?:display\s*:\s*none|width\s*=\s*[\"']?0)",
    ),
    ("document_write_unescape", "malicious", "HIGH", r"document\.write\s*\(\s*unescape"),
    # -- redirects and client-side script -----------------------------------
    (
        "js_redirect_suspicious_tld",
        "redirect",
        "HIGH",
        r"(?:location(?:\.href|\.replace|\.assign)?\s*[=(]|window\.open\s*\(|url\s*=)[^;]{0,80}"
        r"https?://[^\s'\"/]*\.(?:tk|ml|ga|cf|gq|top|xyz|click|icu|cyou|buzz|rest|zip|mov)\b",
    ),
    (
        "js_redirect_external",
        "redirect",
        "MEDIUM",
        r"(?:window\.|document\.|top\.|self\.)?location(?:\.href|\.replace|\.assign)?\s*[=(]\s*['\"]\s*https?://",
    ),
    (
        "meta_refresh_external",
        "redirect",
        "LOW",
        r"<meta[^>]{0,200}http-equiv\s*=\s*['\"]?refresh[^>]{0,200}url\s*=\s*['\"]?https?://",
    ),
    (
        "header_redirect_request_input",
        "redirect",
        "HIGH",
        r"header\s*\(\s*['\"]location:\s*['\"]?\s*\.?\s*\$_(?:GET|POST|REQUEST|COOKIE)",
    ),
    (
        "js_packer",
        "obfuscated",
        "HIGH",
        r"eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,?\s*",
    ),
    (
        "js_hex_identifiers",
        "obfuscated",
        "HIGH",
        r"_0x[0-9a-f]{4,6}\b(?:[^_]{0,60}_0x[0-9a-f]{4,6}\b){2}",
    ),
    (
        "js_fromcharcode_array",
        "obfuscated",
        "MEDIUM",
        r"String\.fromCharCode\s*\((?:\s*\d{1,3}\s*,){5,}",
    ),
    (
        "js_xor_decoder",
        "obfuscated",
        "HIGH",
        r"charCodeAt\s*\([^)]{0,40}\)\s*\^|\^\s*[\w.]{0,40}charCodeAt\s*\(",
    ),
    (
        "js_eval_atob",
        "obfuscated",
        "HIGH",
        r"(?:eval|Function)\s*\(\s*(?:atob|unescape|decodeURIComponent)\s*\(",
    ),
    (
        "js_document_write_encoded",
        "obfuscated",
        "MEDIUM",
        r"document\.write\s*\(\s*(?:unescape|atob|decodeURIComponent)\s*\(",
    ),
    # -- injection stored as data (SQLi / XSS) ------------------------------
    (
        "sql_injection_union",
        "injection",
        "HIGH",
        r"\bunion\s+(?:all\s+)?select\b[^;]{0,200}\bfrom\b",
    ),
    (
        "sql_injection_stacked",
        "injection",
        "CRITICAL",
        r"[;)\s]\s*(?:delete|insert|update|drop|truncate|alter|create)\s+(?:from|into|table|database|user|admin)",
    ),
    (
        "sql_injection_file_ops",
        "injection",
        "CRITICAL",
        r"\b(?:load_file|load\s+data\s+(?:local\s+)?infile|into\s+(?:out|dump)file|xp_cmdshell|sys_exec|lib_mysqludf)\b",
    ),
    (
        "sql_injection_time_based",
        "injection",
        "HIGH",
        r"\b(?:sleep|benchmark|pg_sleep)\s*\(\s*\d+\s*\)",
    ),
    (
        "sql_injection_metadata",
        "injection",
        "MEDIUM",
        r"\binformation_schema\.(?:tables|columns|schemata|user_privileges)\b",
    ),
    (
        "xss_script_alert",
        "injection",
        "HIGH",
        r"<script[^>]{0,200}>\s*(?:alert|prompt|confirm|eval|document\.cookie)",
    ),
    (
        "xss_event_handler",
        "injection",
        "MEDIUM",
        r"<[a-z][^>]{0,200}\bon(?:error|load|mouseover|focus)\s*=\s*['\"]?\s*(?:alert|eval|document\.cookie|javascript:)",
    ),
    (
        "external_script_include",
        "web",
        "MEDIUM",
        r"<script[^>]{0,200}\bsrc\s*=\s*['\"]?https?://(?![\w.-]*(?:jsdelivr\.net|googleapis\.com|gstatic\.com|jquery\.com|cloudflare\.com|bootstrapcdn\.com|fontawesome\.com))",
    ),
    (
        "external_iframe",
        "web",
        "MEDIUM",
        r"<iframe[^>]{0,200}\bsrc\s*=\s*['\"]?https?://(?![\w.-]*(?:youtube|youtu\.be|vimeo|google|facebook)\b)",
    ),
    # -- web server configuration stored in the database --------------------
    (
        "htaccess_php_handler",
        "webserver",
        "CRITICAL",
        r"\b(?:addtype|addhandler|sethandler)\s+application/x-httpd-(?:php|fastcgi)",
    ),
    (
        "auto_prepend_file",
        "webserver",
        "HIGH",
        r"\bauto_(?:prepend|append)_file\s*=",
    ),
    (
        "php_value_directive",
        "webserver",
        "HIGH",
        r"\bphp_value\s+(?:auto_prepend_file|auto_append_file|allow_url_include|open_basedir|disable_functions|extension_dir)",
    ),
    (
        "htaccess_files_match",
        "webserver",
        "MEDIUM",
        r"<filesmatch[^>]{0,120}\.(?:php|phtml|phar)\b",
    ),
    (
        "iis_handler_php",
        "webserver",
        "HIGH",
        r"<(?:add|handlers?)\b[^>]{0,200}\.php[^>]{0,80}(?:scriptprocessor|fastcgi)",
    ),
    # -- C2 infrastructure and dead drops ----------------------------------
    (
        "dead_drop_service",
        "c2",
        "MEDIUM",
        r"\b(?:pastebin\.com|hastebin\.com|paste\.ee|transfer\.sh|file\.io|0x0\.st|termbin\.com|"
        r"discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|ngrok\.io|trycloudflare\.com|"
        r"serveo\.net|webhook\.site|requestbin\.net)\b",
    ),
    (
        "url_shortener",
        "c2",
        "LOW",
        r"\b(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|is\.gd|ow\.ly|cutt\.ly|rb\.gy|shorturl\.at|buff\.ly)\b",
    ),
    (
        "dns_exfil_label",
        "c2",
        "MEDIUM",
        r"\b[a-z0-9]{25,}\.[a-z0-9-]+\.[a-z]{2,}\b",
    ),
    # -- compiled code / binaries as text ----------------------------------
    (
        "elf_binary_text",
        "bytecode",
        "HIGH",
        r"(?<![0-9a-f])7f454c46(?:01|02)|\\x7fELF|(?<![A-Za-z0-9+/])f0VMRg[A-Za-z0-9+/]{4}",
    ),
    ("pe_binary_text", "bytecode", "HIGH", r"(?<![0-9a-f])4d5a9000|(?<![A-Za-z0-9+/])TVqQAAMAAAAE"),
    (
        "java_class_text",
        "bytecode",
        "HIGH",
        r"(?<![0-9a-f])cafebabe(?:0000|0001)|(?<![A-Za-z0-9+/])yv66vg[A-Za-z0-9+/]{2}",
    ),
    # -- serialization -----------------------------------------------------
    (
        "php_serialized_object",
        "serialized",
        "MEDIUM",
        r"O:\d+:\"[A-Za-z_\\][A-Za-z0-9_\\]*\":\d+:\{",
    ),
    (
        "php_magic_method_gadget",
        "serialized",
        "HIGH",
        r"(?:__destruct|__wakeup|__toString|__call)\b.{0,200}(?:SoapClient|Monolog\\\\|GuzzleHttp\\\\|Symfony\\\\Component\\\\|Illuminate\\\\|Zend\\\\|PHPUnit\\\\)",
    ),
    ("base64_decode_call", "base64", "MEDIUM", r"base64_decode\s*\("),
]

_COMPILED = [
    (kind, category, severity, re.compile(pattern, _FLAGS))
    for kind, category, severity, pattern in _TEXT_PATTERNS
]

# Long base64 candidates: decoded once, then re-checked.
_B64_CANDIDATE = re.compile(r"[A-Za-z0-9+/]{120,}={0,2}")
_JS_MARKER = re.compile(
    r"<script|<iframe|document\.(?:write|cookie|location)|window\.location|"
    r"location\.(?:replace|href)|fromcharcode|unescape\s*\(|atob\s*\(|eval\s*\(",
    _FLAGS,
)
_EXTERNAL_URL = re.compile(r"https?://[^\s'\"]{4,}", _FLAGS)
_DATA_URI_NON_SCRIPT = re.compile(r"data:(?:image|font|audio|video)/[\w.+-]+;base64,?\s*$", _FLAGS)
_INSTITUTIONAL_HOST = re.compile(
    r"https?://[\w.-]*\.(?:gov|gov\.[a-z]{2}|edu|edu\.[a-z]{2}|ac\.[a-z]{2}|mil|"
    r"mil\.[a-z]{2}|gob\.[a-z]{2}|go\.[a-z]{2})\b",
    _FLAGS,
)
_IMAGE_MAGIC = (b"\x89PNG", b"GIF8", b"\xff\xd8\xff", b"RIFF", b"BM", b"\x00\x00\x01\x00")
_PLAIN_B64 = re.compile(r"[A-Za-z0-9+/]+={0,2}")
_XOR_MARKER = re.compile(
    r"<\?php|<script|eval\s*\(|document\.write|location\.(?:href|replace)|atob\s*\(|"
    r"String\.fromCharCode|shell_exec|system\s*\(",
    _FLAGS,
)
_PHP_TAG = re.compile(r"<\?(?:php|=)", _FLAGS)
_DECODED_EXEC = re.compile(
    r"\b(?:eval|system|exec|shell_exec|passthru|popen|proc_open|assert|create_function|"
    r"base64_decode|gzinflate)\b\s*\(?|"
    r"preg_replace\s*\(\s*['\"][^'\"]*/e['\"]|"
    r"\$_(?:POST|GET|REQUEST|COOKIE)\b",
    _FLAGS,
)
_REQUEST_INPUT = re.compile(r"\$_(?:POST|GET|REQUEST|COOKIE|FILES)\b", _FLAGS)
_SERIALIZED = re.compile(r"O:\d+:\"[A-Za-z_\\][A-Za-z0-9_\\]*\":\d+:\{")

_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


def _snippet(text: str, start: int, end: int) -> str:
    lo = max(0, start - 40)
    hi = min(len(text), end + 40)
    return text[lo:hi].replace("\r", " ").replace("\n", " ")[:SNIPPET]


def _decode_raw(candidate: str) -> bytes | None:
    """Base64-decode one layer, transparently unpacking gzip data."""

    padded = candidate + "=" * (-len(candidate) % 4)
    try:
        raw = base64.b64decode(padded, validate=False)
    except (binascii.Error, ValueError):
        return None
    if not raw:
        return None
    # Images and fonts are benign encoded content: never treat them as code.
    if raw.startswith(_IMAGE_MAGIC):
        return None
    if raw[:2] == b"\x1f\x8b":
        try:
            raw = gzip.decompress(raw)
        except (OSError, EOFError):
            return None
        if raw.startswith(_IMAGE_MAGIC):
            return None
    return raw


_BCRYPT_PREFIX = re.compile(r"\$2[aby]?\$\d{2}\$")
_VOWELS = set("aeiou")


def _is_dns_exfil(text: str, start: int, end: int) -> bool:
    """Tell a data-carrying subdomain from a hash or an ordinary hostname."""

    label = text[start:end].split(".", 1)[0].lower()
    if len(label) < 30:
        return False
    if _BCRYPT_PREFIX.search(text[max(0, start - 12) : start]):
        return False
    # Inside a URL or right after "@", the "long label" is a real hostname.
    window = text[max(0, start - 40) : start]
    if "://" in window or "@" in window:
        return False
    digits = sum(ch.isdigit() for ch in label)
    if digits / len(label) < 0.2:
        return False
    # Random-looking labels have few vowels; natural words are mostly vowels.
    letters = [ch for ch in label if ch.isalpha()]
    if letters and sum(ch in _VOWELS for ch in letters) / len(letters) > 0.45:
        return False
    return True


def _to_text(raw: bytes) -> str | None:
    text = raw.decode("utf-8", errors="replace")
    # A replacement character means the bytes were not text: binary blobs
    # (encrypted configs, images without a known magic) must not pass.
    printable = sum(
        1
        for ch in text[:2000]
        if (ch.isprintable() and ch != "\ufffd") or ch in "\r\n\t"
    )
    if not text or printable / min(len(text), 2000) < 0.85:
        return None
    return text


def _decode_layers(candidate: str, depth: int = 3) -> str | None:
    """Decode nested base64/gzip layers (droppers often stack two or three)."""

    current = candidate
    last: str | None = None
    for _ in range(depth):
        raw = _decode_raw(current)
        if raw is None:
            return last
        text = _to_text(raw)
        if text is None:
            return last
        last = text
        compact = re.sub(r"\s+", "", text)
        if len(compact) >= 120 and _PLAIN_B64.fullmatch(compact):
            current = compact
            continue
        return text
    return last


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    value = 0.0
    for count in counts:
        if count:
            probability = count / total
            value -= probability * math.log2(probability)
    return value


def _xor_payload(raw: bytes) -> tuple[int, str] | None:
    """Try single-byte XOR keys on a binary blob, returning (key, marker).

    Payloads hidden this way are common in injected content: the stored value
    is base64 of XOR-ed bytes, so it passes a base64 decode and then looks like
    random binary. Only blobs with high entropy are tried, with a hard cap so a
    large table cannot turn the scan into a brute-force job.
    """

    if not (200 <= len(raw) <= 20_000):
        return None
    sample = raw[:4_000]
    # XOR of ASCII text stays in a narrow byte range (entropy around 4-5), so
    # the marker match below is the real discriminator; only flat data is out.
    if _entropy(sample) < 3.5:
        return None
    for key in range(1, 256):
        decoded = bytes(byte ^ key for byte in sample)
        text = decoded.decode("utf-8", errors="ignore")
        marker = _XOR_MARKER.search(text)
        if marker:
            return key, marker.group(0)
    return None


def _scan_text(column: str, text: str, findings: list[dict[str, Any]]) -> None:
    for kind, category, severity, regex in _COMPILED:
        match = regex.search(text)
        if match:
            # Obfuscated mailto addresses are anti-spam, not malware.
            if kind == "js_fromcharcode_array" and "mailto" in text[
                max(0, match.start() - 200) : match.end()
            ].lower():
                continue
            # Redirects to institutional hosts are routine legacy content.
            if kind == "js_redirect_external" and _INSTITUTIONAL_HOST.search(
                text, match.start()
            ):
                continue
            # Long labels are also bcrypt hashes and normal subdomains: keep
            # only random-looking, digit-heavy labels outside a URL or a hash.
            if kind == "dns_exfil_label" and not _is_dns_exfil(
                text, match.start(), match.end()
            ):
                continue
            findings.append(
                {
                    "column": column,
                    "kind": kind,
                    "category": category,
                    "severity": severity,
                    "snippet": _snippet(text, match.start(), match.end()),
                }
            )

    xor_attempts = 0
    for checked, candidate in enumerate(_B64_CANDIDATE.finditer(text)):
        if checked >= MAX_BLOBS_PER_CELL:
            break
        # data:image/... and data:font/... are declared non-script content.
        head = text[max(0, candidate.start() - 40) : candidate.start()]
        if _DATA_URI_NON_SCRIPT.search(head):
            continue
        decoded = _decode_layers(candidate.group(0))
        if decoded is None:
            # Binary after base64: a single-byte XOR layer is the usual dropper.
            if xor_attempts >= MAX_XOR_PER_CELL:
                continue
            xor_attempts += 1
            raw = _decode_raw(candidate.group(0))
            xor_hit = _xor_payload(raw) if raw is not None else None
            if xor_hit is not None:
                key, marker = xor_hit
                findings.append(
                    {
                        "column": column,
                        "kind": "xor_encoded_payload",
                        "category": "obfuscated",
                        "severity": "MEDIUM",
                        "snippet": f"xor key 0x{key:02x} -> {marker}",
                    }
                )
            continue
        if _DECODED_EXEC.search(decoded) and _REQUEST_INPUT.search(decoded):
            findings.append(
                _decoded_finding(column, "base64_exec_request_input", "base64", "CRITICAL", decoded)
            )
        elif _DECODED_EXEC.search(decoded):
            findings.append(
                _decoded_finding(column, "base64_exec_primitive", "base64", "HIGH", decoded)
            )
        elif _JS_MARKER.search(decoded):
            # Encoded client-side script: redirects to external hosts are the usual payload.
            severity = (
                "CRITICAL"
                if _EXTERNAL_URL.search(decoded) and "location" in decoded.lower()
                else "HIGH"
            )
            findings.append(
                _decoded_finding(column, "base64_js_payload", "base64", severity, decoded)
            )
        elif _PHP_TAG.search(decoded):
            # A bare `<?php` tag is legitimate custom PHP stored by form
            # builders; only execution primitives (matched above) are HIGH.
            findings.append(
                _decoded_finding(column, "base64_php_code", "base64", "LOW", decoded)
            )
        elif _SERIALIZED.search(decoded):
            # PHP serialized object/array without execution primitives:
            # legitimate CMS configuration, not malicious code.
            findings.append(
                _decoded_finding(column, "base64_php_serialized", "serialized", "LOW", decoded)
            )
        else:
            # Printable garbage can still be XOR-ed a second time (XOR of ASCII
            # stays printable), so try a key before calling the blob benign.
            raw = _decode_raw(candidate.group(0))
            xor_hit = (
                _xor_payload(raw)
                if raw is not None and xor_attempts < MAX_XOR_PER_CELL
                else None
            )
            if xor_hit is not None:
                xor_attempts += 1
                key, marker = xor_hit
                findings.append(
                    {
                        "column": column,
                        "kind": "xor_encoded_payload",
                        "category": "obfuscated",
                        "severity": "MEDIUM",
                        "snippet": f"xor key 0x{key:02x} -> {marker}",
                    }
                )
            else:
                # Benign blob (form config, cached data): recorded, kept at LOW.
                findings.append(
                    _decoded_finding(column, "base64_blob", "base64", "LOW", decoded)
                )


def _decoded_finding(
    column: str, kind: str, category: str, severity: str, decoded: str
) -> dict[str, Any]:
    return {
        "column": column,
        "kind": kind,
        "category": category,
        "severity": severity,
        "snippet": decoded[:SNIPPET].replace("\r", " ").replace("\n", " "),
    }


def _findings(row: dict[str, Any]) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for column, raw in row.items():
        if not isinstance(raw, str) or not raw:
            continue
        before = len(found)
        _scan_text(column, raw[:MAX_CELL_LENGTH], found)
        for item in found[before:]:
            key = (item["column"], item["kind"])
            if key in seen:
                found.remove(item)
            else:
                seen.add(key)
    return found


def rule(row: dict[str, Any]) -> RuleMatch | None:
    """Return one match per row with every code-family finding in it."""

    findings = _findings(row)
    if not findings:
        return None
    severity = max((f["severity"] for f in findings), key=lambda s: _RANK[s])
    categories = sorted({f["category"] for f in findings})
    return RuleMatch(
        rule_id="python:db:code_patterns",
        rule_type="PYTHON",
        rule_name="Malicious or obfuscated code stored in database",
        severity=severity,
        tags=["attack.persistence", "attack.t1505.003", *(f"code:{c}" for c in categories)],
        meta={"source": "code_patterns.py", "categories": categories},
        matched_data={"findings": findings},
        row_pk=row.get("id"),
    )
