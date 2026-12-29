"""Vindex configuration: YAML + env + CLI overrides."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings, SettingsConfigDict

_ENV_PATTERN = re.compile(r"\$\{ENV:([A-Za-z_][A-Za-z0-9_]*)\}")

# Root directory of internal rule packs bundled with the package.
_INTERNAL_RULES_ROOT = Path(__file__).resolve().parent / "data" / "rules" / "internal"
# Public alias used by the persistent installer/remapper.
INTERNAL_RULES_ROOT = _INTERNAL_RULES_ROOT


def _default_yara_dirs() -> list[str]:
    """Default YARA rule directories shared by the files and EVTX modules."""

    return [
        str(_INTERNAL_RULES_ROOT / "yara"),
        "rules/external/yara",
        "rules/external/extra/yara",
    ]


def interpolate_env(value: Any) -> Any:
    """Recursively replace ``${ENV:VAR}`` placeholders with environment values.

    Missing variables interpolate to an empty string so that optional
    credentials do not break loading.
    """

    if isinstance(value, str):
        return _ENV_PATTERN.sub(lambda m: os.environ.get(m.group(1), ""), value)
    if isinstance(value, list):
        return [interpolate_env(item) for item in value]
    if isinstance(value, dict):
        return {key: interpolate_env(item) for key, item in value.items()}
    return value


class DatabaseConfig(BaseModel):
    """Database target: either a URI or structured connection settings.

    Explicit fields override the values parsed from ``uri``, which allows
    keeping hosts/usernames in a URI and the secret in an environment variable.
    """

    uri: str | None = None
    type: str | None = None  # mysql | postgresql | sqlite
    host: str | None = None
    port: int | None = None
    username: str | None = None
    password: str | None = None
    database: str | None = None

    # TLS / SSL
    ssl_ca: str | None = None
    ssl_cert: str | None = None
    ssl_key: str | None = None
    # PostgreSQL: disable|allow|prefer|require|verify-ca|verify-full
    ssl_mode: str | None = None
    ssl_root_cert: str | None = None

    # Transport / driver options
    unix_socket: str | None = None
    connect_timeout: int | None = None
    charset: str | None = None

    extra_params: dict[str, Any] = Field(default_factory=dict)


class ScanConfig(BaseModel):
    modules: list[str] = Field(default_factory=lambda: ["sql"])  # sql | files | logs | evtx
    tables: list[str] = Field(default_factory=lambda: ["*"])
    exclude_tables: list[str] = Field(default_factory=list)
    batch_size: int = 10_000
    max_workers: int | None = None
    use_processes: bool = True
    resume: bool = False
    scan_id: str | None = None
    yara_max_blob_size: int = 67_108_864
    yara_chunk_size: int = 1_048_576
    # YARA engine: "auto" (default; hybrid: YARA-X first, yara-python for the
    # rule files YARA-X rejects), "yara-python" (legacy only) or "yara-x"
    # (Rust engine only). "auto" is identical to yara-python when the optional
    # yara-x package is not installed.
    yara_engine: str = "auto"
    # Collapse repeated log/EVTX findings for the same rule, asset and primary
    # subject (IP, account, process, path, ...) into one finding carrying
    # ``meta.occurrences`` and sample locations. Small clusters stay verbatim.
    aggregate_repeats: bool = True
    aggregate_repeat_threshold: int = 5

    @property
    def effective_max_workers(self) -> int:
        """Worker count actually used by the scanners.

        When ``max_workers`` is ``None`` (auto), the value is derived from the
        CPU count and capped at 8: YARA/Sigma release the GIL and scale well
        with cores, but beyond ~8 the disk or database usually becomes the
        bottleneck. An explicit ``max_workers`` (config or ``--workers``) always
        wins.
        """

        if self.max_workers is not None:
            return max(1, self.max_workers)
        return max(1, min(8, os.cpu_count() or 1))


class FilesConfig(BaseModel):
    """File-system scanning settings (YARA, hashes and IOC matching)."""

    paths: list[str] = Field(default_factory=list)
    exclude: list[str] = Field(
        default_factory=lambda: [
            "**/.git/**",
            "**/node_modules/**",
            "**/__pycache__/**",
            "**/.venv/**",
            "**/venv/**",
        ]
    )
    max_file_size: int = 67_108_864
    follow_symlinks: bool = False
    hash_matching: bool = True
    # Fast YARA mode skips string-offset capture (faster on large corpora, but
    # findings no longer list the matched string identifiers).
    yara_fast: bool = False
    # Per-file YARA timeout in seconds (0 = no limit).
    yara_timeout: int = 0


class LogsConfig(BaseModel):
    """Log-file scanning settings (Sigma in memory, plus IOC matching)."""

    paths: list[str] = Field(default_factory=list)
    exclude: list[str] = Field(default_factory=list)
    # auto | apache | nginx | json | syslog | kv | raw | csv | audit | mail |
    # firewall | dhcp | dns | web_error | nginx_error | samba | postgres |
    # mysql | clamav | dpkg | pylog | dnsmasq | haproxy | openvpn | squid |
    # cups_access | cups_error | apt | app | vpcflow | aws_alb | zeek | xorg |
    # alternatives | cisco_asa | pfsense | paloalto
    format: str = "auto"
    sigma_dirs: list[str] = Field(default_factory=lambda: [str(_INTERNAL_RULES_ROOT / "web-logs")])
    max_line_length: int = 65_536
    # CSV logs (auto-detected from .csv/.tsv/.csv.gz/.tsv.gz in format auto,
    # or forced with format: csv): column parsing settings.
    csv_delimiter: str = "auto"  # auto | ",", ";", "\t", "|" ...
    csv_quotechar: str = '"'
    csv_escapechar: str | None = None
    csv_skipinitialspace: bool = False
    csv_has_header: bool = True
    # Explicit column names. They override the header row (when present) or
    # name the columns of headerless files.
    csv_columns: list[str] = Field(default_factory=list)
    csv_encoding: str = "utf-8-sig"
    # Flatten JSON objects contained in CSV cells (nested keys become fields).
    csv_flatten_json: bool = True
    # Built-in conveniences: expose the last segment of dotted headers and
    # derive canonical aliases (srcip -> src_ip, devname -> host, ...). Turn
    # off for fully custom schemas; explicit csv_aliases/csv_mapping always win.
    csv_auto_aliases: bool = True
    # Extra canonical aliases: canonical field -> source field names, e.g.
    # {"src_ip": ["source_address", "saddr"]}.
    csv_aliases: dict[str, list[str]] = Field(default_factory=dict)
    # Header -> canonical Sigma field name, e.g. {"srcip": "src_ip"}.
    csv_mapping: dict[str, str] = Field(default_factory=dict)
    # Reduce noise from failed web requests. Applies only to log matches that
    # carry an HTTP ``status`` (access logs). A request whose status means it
    # did *not* succeed is treated as noise, the same way a 404 is:
    #   - a few such requests are dropped;
    #   - many repeated ones (same rule + same client + same status, i.e.
    #     fuzzing / reconnaissance) collapse into one aggregated finding.
    # 5xx is never dropped (a server error often means the exploit *succeeded*),
    # and any status not listed below is kept unchanged.
    http_filter: bool = True
    # Statuses considered "the attempt did not succeed". Default: the 4xx
    # client errors (400/401/403/404/405/501), which all mean the request was
    # rejected or could not be served. 404 is the canonical case (resource not
    # found). Set to [] to keep every status, or e.g. [404] to filter only
    # not-found probes.
    http_failed_statuses: list[int] = Field(default_factory=lambda: [400, 401, 403, 404, 405, 501])
    # Minimum number of repeated failed requests (same rule + client + status)
    # that produce an aggregated recon/fuzzing finding. Below this threshold the
    # matches are discarded.
    http_repeat_threshold: int = 5
    # SQL-injection severity policy for web logs (internal and downloaded
    # rules): HTTP 404 probes are discarded; successful requests (2xx/5xx) are
    # HIGH; a successful GET whose response body is at least this many bytes is
    # CRITICAL; other failed statuses are capped at MEDIUM. Ordinary HTML
    # pages are ~20-40 KB, so the default only escalates large transfers.
    sql_injection_critical_bytes: int = 100_000
    # Firewall IOC handling:
    # - outbound traffic toward an IOC destination keeps its original severity
    #   (potential C2/lateral-movement behaviour, never downgraded);
    # - inbound traffic from an external IOC source is normal internet noise
    #   below ``firewall_inbound_repeat_threshold`` occurrences and is dropped;
    #   above it, allowed traffic keeps its severity while blocked/failed
    #   traffic is downgraded one severity level (HIGH -> MEDIUM, ...);
    # - ambiguous/other blocked IOC matches are dropped when isolated and
    #   downgraded when persistent on a single external endpoint.
    firewall_filter: bool = True
    firewall_allowed_actions: list[str] = Field(
        default_factory=lambda: [
            "allowed",
            "allow",
            "accept",
            "accepted",
            "permit",
            "permitted",
            "pass",
            "passed",
            "success",
            "ok",
        ]
    )
    firewall_blocked_actions: list[str] = Field(
        default_factory=lambda: [
            "blocked",
            "block",
            "deny",
            "denied",
            "drop",
            "dropped",
            "reject",
            "rejected",
            "discard",
            "discarded",
            "failure",
            "failed",
            "fail",
        ]
    )
    firewall_repeat_threshold: int = 5
    # Minimum inbound matches from the same external IOC source (per rule and
    # source) to be considered a finding instead of ordinary internet traffic.
    firewall_inbound_repeat_threshold: int = 15


class EvtxConfig(BaseModel):
    """Windows Event Log (.evtx) scanning settings.

    Records are parsed and flattened to a field mapping (System fields such as
    ``EventID``/``Channel``/``Computer`` plus the ``EventData``/``UserData``
    values) and then evaluated against Sigma rules, YARA rules on the record
    XML and IOC indicators. Requires the ``python-evtx`` package.
    """

    paths: list[str] = Field(default_factory=list)
    exclude: list[str] = Field(default_factory=list)
    # EVTX reuses the shared Sigma directories (`rules.sigma_dirs`), filtering
    # rules to `product: windows`. Directories listed here are added on top
    # for EVTX only and may also contain curated rules without a logsource.
    extra_sigma_dirs: list[str] = Field(default_factory=list)
    # Hayabusa-rules trees (Yamato Security): each directory is an extracted
    # hayabusa-rules repository with `sigma/` and `hayabusa/` subdirectories
    # and `config/`. Loaded for EVTX only; Hayabusa's curated rules take
    # precedence over SigmaHQ duplicates by title, and Hayabusa's deprecated,
    # unsupported, noisy and excluded rules are skipped.
    hayabusa_dirs: list[str] = Field(
        default_factory=lambda: ["rules/external/hayabusa"]
    )
    # Additional YARA rule directories applied to each record's XML bytes.
    # Leave empty to use only log-oriented rules (rule names starting with
    # ``LOG_``/``EVTX_``) discovered in ``rules.yara_dirs``: the full file
    # corpus targets binaries and is slow/noisy on EVTX XML.
    yara_dirs: list[str] = Field(default_factory=list)
    # Automatically apply the log-oriented YARA rules found in
    # ``rules.yara_dirs`` to EVTX record XML when ``evtx.yara_dirs`` is empty.
    auto_log_yara: bool = True
    # Records whose XML exceeds this many bytes are skipped with a warning.
    max_record_length: int = 65_536
    # Optional time window on the record SystemTime (ISO-8601). Off unless set.
    # Naive values are read as UTC. Records without a timestamp are kept.
    since: str | None = None
    until: str | None = None
    # Event exports produced elsewhere (Wazuh/Elastic CSV, Hayabusa-style
    # timelines). Events also present in the EVTX set are discarded; events that
    # differ or are missing from the EVTX set are reported as findings.
    external_events: list[str] = Field(default_factory=list)


class CustodyConfig(BaseModel):
    """Chain-of-custody artifacts written next to every scan.

    The manifest lists each input file with its SHA-256, size, mtime and what
    the scan did with it (scanned, duplicate, skipped), plus a run record with
    the tool version, host, command line, configuration digest and the hash of
    every output produced.
    """

    manifest: bool = True
    # Directory for ``scan_<ts>.manifest.csv`` and ``scan_<ts>.custody.json``.
    # Empty means the output directory.
    dir: str = ""


class TimelineConfig(BaseModel):
    """Chronological export of parsed events (DFIR timeline).

    Off by default: a full timeline of large event logs is big. The CSV uses
    the Timesketch-compatible ``datetime``/``message``/``timestamp_desc``
    columns, so it can be imported as-is.
    """

    enabled: bool = False
    # ``all`` exports every record in the time window; ``matches`` only records
    # with at least one finding.
    scope: str = "all"
    # Output CSV path; empty means ``<output_dir>/scan_<ts>_timeline.csv``.
    path: str = ""
    # Scratch directory for per-worker shards. Set by the scanner at run time.
    work_dir: str = ""


class PlasoConfig(BaseModel):
    """Export of the timeline in the log2timeline (L2T) CSV format.

    Plaso/log2timeline can ingest this CSV directly, so the timeline extraction
    is usable as a plaso timeline without installing plaso itself. Off by
    default.
    """

    enabled: bool = False
    # Output CSV path; empty means ``<output_dir>/scan_<ts>_plaso.csv``.
    path: str = ""


class RansomwareConfig(BaseModel):
    """Directory trees inspected for ransom notes and encrypted-file suffixes."""

    paths: list[str] = Field(default_factory=list)


class NetworkConfig(BaseModel):
    """Client network context used to classify IP addresses.

    ``internal`` lists corporate/NAT/egress ranges that are not RFC1918.
    Sigma rules whose filters describe local/private ranges treat these ranges
    as local too, and export anomaly analysis uses them as internal networks.
    """

    internal: list[str] = Field(default_factory=list)


class SuppressionRule(BaseModel):
    """A generic finding suppression rule (client allowlist/tuning).

    All configured selectors must match: ``rule`` is a case-insensitive glob
    against the rule name or rule id, ``origin`` is the scan module, and
    ``field`` names a field in ``matched_data.fields``, ``matched_data`` or
    ``meta``. At least one value predicate (``equals``/``contains``/``glob``/
    ``regex``/``cidr``) can further restrict the field value.
    """

    rule: str | None = None
    origin: str | None = None
    field: str | None = None
    equals: str | None = None
    contains: str | None = None
    glob: str | None = None
    regex: str | None = None
    cidr: str | None = None
    reason: str = ""


class ExportsConfig(BaseModel):
    """Network/auth exports (CSV or key=value) analysed as informational context.

    These are extracts derived from logs, not native logs: anomalies and IOCs
    from them are tagged ``extract`` and rated LOW.
    """

    paths: list[str] = Field(default_factory=list)
    # Address ranges considered internal, in addition to RFC1918 and loopback.
    # Kept for backwards compatibility; prefer ``network.internal``.
    internal: list[str] = Field(default_factory=list)
    # IANA timezone used for export timestamps that carry no numeric offset
    # (e.g. "Europe/Rome"). UTC by default: no locale assumption.
    timezone: str = "UTC"


# Curated internal rule packs applied to database rows: Sigma YAML and Python
# checks for generic post-exploitation traces and product-specific persistence.
# ``web-logs`` and ``scenarios`` are deliberately absent: web-log Sigma rules
# belong to the log module and scenarios are SQL hunts loaded by their own
# runner.
INTERNAL_DB_RULE_DIRS: list[str] = [
    str(_INTERNAL_RULES_ROOT / "db"),
    str(_INTERNAL_RULES_ROOT / "generic"),
    str(_INTERNAL_RULES_ROOT / "joomla"),
    str(_INTERNAL_RULES_ROOT / "wordpress"),
    str(_INTERNAL_RULES_ROOT / "drupal"),
    str(_INTERNAL_RULES_ROOT / "magento"),
    str(_INTERNAL_RULES_ROOT / "moodle"),
    str(_INTERNAL_RULES_ROOT / "phpmyadmin"),
    str(_INTERNAL_RULES_ROOT / "prestashop"),
]


class RulesConfig(BaseModel):
    yara_dirs: list[str] = Field(default_factory=_default_yara_dirs)
    # YARA rules applied to database cells. The full file-oriented set is not
    # used here: curated Sigma/Python packs cover database contents, while
    # generic file rules only add noise and scan time. Point this at a small
    # subset (for example signature-base webshells) if you want YARA on rows.
    yara_db_dirs: list[str] = Field(default_factory=list)
    # Use the same directories as ``yara_dirs`` for database cells. The full
    # file-oriented set can be expensive on large text tables, but applications
    # storing whole scripts or binaries in rows may benefit. Tune per target
    # instead of assuming.
    yara_db_full: bool = True
    # Companion rule files (utility helpers, include fragments, deprecated
    # signatures) are not detections on their own and are skipped by default.
    yara_exclude: list[str] = Field(
        default_factory=lambda: [
            "**/utils/**",
            "**/deprecated/**",
            "**/includes/**",
            "**/index*.yar",
            "**/*_index.yar",
        ]
    )
    sigma_dirs: list[str] = Field(
        default_factory=lambda: [
            "rules/external/sigma",
            "rules/external/extra/sigma",
            *INTERNAL_DB_RULE_DIRS,
        ]
    )

    @property
    def effective_yara_db_dirs(self) -> list[str]:
        """Directories to compile for database cells."""

        if self.yara_db_full:
            return list(self.yara_dirs)
        return list(self.yara_db_dirs)

    sigma_mode: str = "sql"  # sql | memory | auto
    dsl_dirs: list[str] = Field(default_factory=list)
    python_dirs: list[str] = Field(default_factory=lambda: list(INTERNAL_DB_RULE_DIRS))
    cache_dir: str = "~/.cache/vindex/rules"


class IOCConfig(BaseModel):
    dirs: list[str] = Field(default_factory=lambda: ["rules/external/iocs"])
    misp_files: list[str] = Field(default_factory=list)
    stix_files: list[str] = Field(default_factory=list)
    csv_files: list[str] = Field(default_factory=list)
    # Reverse IOCs (allowlist): indicators that must never raise an IOC finding.
    # ``whitelist`` accepts inline values (``10.0.0.5``, ``domain:corp.example``,
    # ``hash_sha256:...``); ``whitelist_files`` and ``whitelist_dirs`` accept CSV
    # files in the same schema as the IOC feeds (or MISP/STIX/plain text, one
    # indicator per line, ``#`` comments, optional ``type:`` prefix).
    whitelist: list[str] = Field(default_factory=list)
    whitelist_files: list[str] = Field(default_factory=list)
    whitelist_dirs: list[str] = Field(default_factory=list)


class OutputHandlerConfig(BaseModel):
    type: str  # jsonl | sarif | console | table | html | sqlite
    path: str | None = None
    level: str = "info"
    database_uri: str | None = None
    table: str | None = None
    # HTML only: cap rendered findings (sorted by severity). 0 = unlimited.
    # Default (None) uses the handler default (2000). Full data stays in the
    # JSONL/SARIF handlers.
    max_findings: int | None = None


class OutputConfig(BaseModel):
    # Default directory for report files when no output handler path is
    # given. Expanded with ``~`` (user home) at setup time. Handlers that are
    # configured with an explicit path are unaffected.
    output_dir: str = "~/.local/vindex/results"
    handlers: list[OutputHandlerConfig] = Field(default_factory=list)


class CustomTypeConfig(BaseModel):
    """A user-defined pseudonym type backed by a regex and a generator.

    ``generator`` is an import path of the form ``"module:function"`` resolved
    lazily when the first match is pseudonymized. A generator receives the
    original text and a scan-stable counter and returns the replacement.
    """

    name: str
    pattern: str
    generator: str  # import path: "module:function"


class PseudonymizationConfig(BaseModel):
    """Reversible, semantic pseudonymization for AI-safe reports.

    Output-only: detection runs on real data, then file-based handlers can emit
    a second, pseudonymized report (``*.ai.*``) safe to submit to an LLM. The
    original values stay in the clear report for internal DFIR use, and a
    per-scan SQLite mapping store lets ``vindex ai decode`` restore originals
    from an LLM response. Disabled by default (zero behavior change).
    """

    enabled: bool = False  # master switch
    ai_output: bool = True  # also emit .ai.* files for file-based handlers
    ai_suffix: str = ".ai"  # suffix inserted before the file extension
    mapping_dir: str = "~/.local/vindex/pseudonymization"  # SQLite DB location
    preserve_fields: list[str] = Field(
        default_factory=lambda: [
            "timestamp",
            "hash_md5",
            "hash_sha256",
            "hash_sha1",
            "rule_id",
            "rule_type",
            "severity",
            "tags",
        ]
    )
    custom_types: list[CustomTypeConfig] = Field(default_factory=list)


class SigmaMappingConfig(BaseModel):
    auto_discover: bool = True
    overrides: dict[str, str] = Field(default_factory=dict)


class LoggingConfig(BaseModel):
    level: str = "INFO"
    format: str = "json"  # json | console


class CleanConfig(BaseModel):
    """Eradication and recovery settings (DFIR-compliant)."""

    # Quarantine directory for moved/deleted items
    quarantine_dir: str = "~/.local/vindex/quarantine"
    # Skip backup before destructive operations (DFIR requires backup+hashing by default)
    skip_backup: bool = False
    backup_dir: str = "~/.local/vindex/backups"
    # Require explicit confirmation for destructive actions
    require_confirmation: bool = True
    # Dry-run mode (show what would be done without doing it)
    dry_run: bool = False
    # Default action for matched items: quarantine | delete | restore | ignore
    default_action: str = "quarantine"
    # Max file size to quarantine (bytes), 0 = no limit
    max_quarantine_size: int = 1073741824  # 1 GB
    # Retain quarantine for N days before auto-cleanup
    quarantine_retention_days: int = 30


class SourceConfig(BaseModel):
    """An additional upstream repository or feed to install with ``vindex update``.

    ``kind`` selects what is downloaded: ``sigma`` and ``yara`` accept single
    rule files or archives (ZIP/TAR); ``ioc`` accepts text, CSV, MISP or STIX
    files. ``auto`` infers the kind from the URL/extension.
    """

    name: str
    url: str
    kind: str = "auto"  # auto | sigma | yara | ioc
    dest: str | None = None
    parser: str | None = None  # IOC parser: auto, urls, domains, ips, cidr, csv, misp, stix, ...
    include: list[str] = Field(default_factory=list)  # fnmatch patterns for archives
    tags: list[str] = Field(default_factory=list)
    severity: str = "MEDIUM"
    enabled: bool = True


def standard_sources() -> list[SourceConfig]:
    """Public, well-known APT/YARA/IOC sources installed by default.

    Licenses differ per upstream: YARA-Rules (GPL-2.0) is the base archive,
    signature-base uses the Detection Rule License 1.1, Trellix Yara-Rules is
    Apache-2.0, ESET malware-ioc is BSD-2-Clause, ReversingLabs YARA is MIT,
    YARA-Forge tooling is GPL-3.0 (the bundled rules keep their upstream
    licenses) and the Blocklist Project is Unlicense. Check them before
    redistributing the downloaded files.
    """

    return [
        SourceConfig(
            name="signature-base",
            kind="yara",
            url="https://github.com/Neo23x0/signature-base/archive/refs/heads/master.zip",
            include=["yara/*.yar", "yara/**/*.yar"],
        ),
        SourceConfig(
            name="signature-base-c2",
            kind="ioc",
            url="https://raw.githubusercontent.com/Neo23x0/signature-base/master/iocs/c2-iocs.txt",
            parser="mixed",
            tags=["apt", "c2"],
            severity="HIGH",
        ),
        SourceConfig(
            name="trellix-yara",
            kind="yara",
            url="https://github.com/advanced-threat-research/Yara-Rules/archive/refs/heads/master.zip",
            include=["**/*.yar"],
        ),
        SourceConfig(
            name="eset-yara",
            kind="yara",
            url="https://github.com/eset/malware-ioc/archive/refs/heads/master.zip",
            include=["**/*.yar"],
        ),
        SourceConfig(
            name="citizenlab-yara",
            kind="yara",
            url="https://github.com/citizenlab/malware-signatures/archive/refs/heads/master.zip",
            include=["**/*.yara", "**/*.yar"],
            tags=["apt", "citizenlab"],
        ),
        SourceConfig(
            name="blocklistproject-ransomware",
            kind="ioc",
            url="https://raw.githubusercontent.com/blocklistproject/Lists/master/ransomware.txt",
            parser="hosts",
            tags=["ransomware", "blocklist"],
            severity="HIGH",
        ),
        SourceConfig(
            name="bartblaze-yara",
            kind="yara",
            url="https://github.com/bartblaze/Yara-rules/archive/refs/heads/master.zip",
            include=["rules/**/*.yar", "rules/**/*.yara"],
            tags=["apt", "crimeware", "ransomware"],
        ),
        # ReversingLabs YARA rules (MIT): malware family signatures only.
        # ``yara/certificate/blocklist.yara`` (931 INFO rules for leaked
        # certificates) is left out because the raw rules carry no severity
        # tag and would default to MEDIUM; add "yara/**/*.yara" to include it.
        SourceConfig(
            name="reversinglabs-yara",
            kind="yara",
            url=(
                "https://github.com/reversinglabs/reversinglabs-yara-rules/"
                "archive/refs/heads/develop.zip"
            ),
            include=[
                "yara/backdoor/*.yara",
                "yara/downloader/*.yara",
                "yara/exploit/*.yara",
                "yara/infostealer/*.yara",
                "yara/pua/*.yara",
                "yara/ransomware/*.yara",
                "yara/rootkit/*.yara",
                "yara/trojan/*.yara",
                "yara/virus/*.yara",
            ],
            tags=["reversinglabs", "malware"],
        ),
        # YARA-Forge: curated, quality-filtered YARA bundle (release asset,
        # GPL-3.0 tooling; rules keep their upstream licenses). The "core"
        # package avoids most overlap with the individual sets above; override
        # this name under update.sources to use extended/full instead.
        SourceConfig(
            name="yara-forge",
            kind="yara",
            url=(
                "https://github.com/YARAHQ/yara-forge/releases/latest/download/"
                "yara-forge-rules-core.zip"
            ),
            include=["**/*.yar"],
            tags=["yara-forge", "curated"],
        ),
        # Tor exit nodes: many legitimate users route through them, so keep the
        # severity low and a dedicated tag for correlation instead of alerting.
        SourceConfig(
            name="tor-exit-nodes",
            kind="ioc",
            url="https://check.torproject.org/torbulkexitlist",
            parser="plain_ip",
            tags=["tor", "exit-node", "anonymizer"],
            severity="LOW",
        ),
        # mthcht/awesome-lists: curated, auto-updated DFIR/network intel (MIT).
        # All-node list (guard+middle+exit); complements the exit-only list above.
        SourceConfig(
            name="awesome-lists-tor",
            kind="ioc",
            url=(
                "https://raw.githubusercontent.com/mthcht/awesome-lists/"
                "main/Lists/TOR/only_tor_exit_nodes_IP_list.csv"
            ),
            parser="plain_ip",
            tags=["tor", "exit-node", "anonymizer"],
            severity="LOW",
        ),
        SourceConfig(
            name="awesome-lists-sinkholed",
            kind="ioc",
            url=(
                "https://raw.githubusercontent.com/mthcht/awesome-lists/"
                "main/Lists/Domains/sinkholed_servers/sinkholed_domains.csv"
            ),
            parser="csv_first_column",
            tags=["sinkhole", "domain"],
            severity="MEDIUM",
        ),
        SourceConfig(
            name="awesome-lists-dyndns",
            kind="ioc",
            url=(
                "https://raw.githubusercontent.com/mthcht/awesome-lists/"
                "main/Lists/DYNDNS/dyndns_list.csv"
            ),
            parser="csv_first_column",
            tags=["dyndns", "dynamic-dns"],
            severity="MEDIUM",
        ),
    ]


class UpdateConfig(BaseModel):
    """Settings for ``vindex update``: base sets, extra sources and IOC feeds."""

    yara_url: str | None = None
    sigma_url: str | None = None
    hayabusa_url: str | None = None
    yara_dest: str = "rules/external/yara"
    sigma_dest: str = "rules/external/sigma"
    hayabusa_dest: str = "rules/external/hayabusa"
    extra_rules_dir: str = "rules/external/extra"
    ioc_dir: str = "rules/external/iocs"
    # Persistent install directory for rules and IOCs (``~/.local/vindex`` by
    # default). ``vindex update --persistent`` installs the official YARA/Sigma
    # rule sets and the IOC feeds here so that ``vindex scan`` picks them up
    # without re-downloading on every run.
    persistent_dir: str = "~/.local/vindex"
    # Propose a re-download at scan startup when the persistent install is
    # older than this many days (default: one week).
    freshness_days: int = 7
    feeds: list[str] = Field(
        default_factory=lambda: [
            "tweetfeed",
            "c2intel-domains",
            "c2intel-ips",
            "et-compromised",
            "spamhaus-drop",
            "openphish",
        ]
    )
    standard_sources: bool = True
    sources: list[SourceConfig] = Field(default_factory=list)


class ScenarioConfig(BaseModel):
    """A read-only SQL hunt that correlates rows across tables."""

    name: str
    description: str = ""
    severity: str = "MEDIUM"
    tags: list[str] = Field(default_factory=list)
    enabled: bool = True
    tables: dict[str, str] = Field(default_factory=dict)
    query: str | None = None
    mysql: str | None = None
    postgresql: str | None = None
    sqlite: str | None = None
    limit: int = 500
    source: str = ""


class ScenariosConfig(BaseModel):
    enabled: bool = True
    dirs: list[str] = Field(default_factory=lambda: [str(_INTERNAL_RULES_ROOT / "scenarios")])
    inline: list[ScenarioConfig] = Field(default_factory=list)
    limit: int = 500


class VindexSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VINDEX_", env_file=".env", extra="ignore")

    database: DatabaseConfig = Field(default_factory=DatabaseConfig)
    scan: ScanConfig = Field(default_factory=ScanConfig)
    files: FilesConfig = Field(default_factory=FilesConfig)
    logs: LogsConfig = Field(default_factory=LogsConfig)
    evtx: EvtxConfig = Field(default_factory=EvtxConfig)
    custody: CustodyConfig = Field(default_factory=CustodyConfig)
    timeline: TimelineConfig = Field(default_factory=TimelineConfig)
    plaso: PlasoConfig = Field(default_factory=PlasoConfig)
    network: NetworkConfig = Field(default_factory=NetworkConfig)
    suppress: list[SuppressionRule] = Field(default_factory=list)
    exports: ExportsConfig = Field(default_factory=ExportsConfig)
    ransomware: RansomwareConfig = Field(default_factory=RansomwareConfig)
    rules: RulesConfig = Field(default_factory=RulesConfig)
    iocs: IOCConfig = Field(default_factory=IOCConfig)
    update: UpdateConfig = Field(default_factory=UpdateConfig)
    scenarios: ScenariosConfig = Field(default_factory=ScenariosConfig)
    output: OutputConfig = Field(default_factory=OutputConfig)
    sigma_mapping: SigmaMappingConfig = Field(default_factory=SigmaMappingConfig)
    pseudonymization: PseudonymizationConfig = Field(default_factory=PseudonymizationConfig)
    logging: LoggingConfig = Field(default_factory=LoggingConfig)
    clean: CleanConfig = Field(default_factory=CleanConfig)


def effective_internal_networks(settings: VindexSettings) -> list[str]:
    """Return configured internal CIDRs, merging ``network.internal`` and the
    legacy ``exports.internal`` without duplicates."""

    return list(
        dict.fromkeys(
            [
                *settings.network.internal,
                *settings.exports.internal,
            ]
        )
    )


def load_config(path: str | Path | None = None) -> VindexSettings:
    """Load configuration from an optional YAML file, merged over defaults/env.

    When no path is given, Vindex looks for the global config file at
    ``~/.config/vindex/config.yaml``; when it is absent, built-in defaults are
    used.

    ``${ENV:VAR}`` placeholders in the YAML file are resolved from the
    environment before validation.
    """

    if path is None:
        global_file = Path("~/.config/vindex/config.yaml").expanduser()
        if global_file.exists():
            path = global_file
        else:
            return VindexSettings()

    config_path = Path(path).expanduser()
    if not config_path.exists():
        raise FileNotFoundError(f"Config file not found: {config_path}")

    with config_path.open("r", encoding="utf-8") as fh:
        data = interpolate_env(yaml.safe_load(fh) or {})

    return VindexSettings.model_validate(data)
