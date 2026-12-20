"""Sigma log-source compatibility helpers shared by log and EVTX scanners."""

from __future__ import annotations

import re
from typing import Any

# Security/System/Application event logs share their channel name with the
# Sigma ``service`` value. Everything else is matched by normalized substring
# (``service: sysmon`` -> channel containing "Sysmon", etc.).
CHANNEL_EQUAL_SERVICES = frozenset({"security", "system", "application"})
SERVICE_ALIASES: dict[str, tuple[str, ...]] = {
    "windefend": ("windowsdefender",),
    "powershell-classic": ("windowspowershell",),
    "terminalservices-localsessionmanager": ("terminalservices",),
    "terminalservices-remoteconnectionmanager": ("terminalservices",),
}
# Abbreviated channels used in timeline/hunting exports (Sec/Sys/App).
CHANNEL_ABBREVIATIONS: dict[str, str] = {
    "sec": "security",
    "sys": "system",
    "app": "application",
}

# Fields expected for Sysmon-style Sigma categories. Category-scoped rules
# without a service (notably keyword-only rules) only apply when the record
# actually carries one of these fields, which prevents matching unrelated
# channels that happen to contain the same text.
CATEGORY_REQUIRED_FIELDS: dict[str, tuple[str, ...]] = {
    "process_creation": ("image", "newprocessname"),
    "process_termination": ("image", "processname"),
    "process_access": ("targetimage", "grantedaccess"),
    "image_load": ("imageloaded",),
    "driver_load": ("imageloaded", "imagepath"),
    "file_event": ("targetfilename", "filename", "objectname"),
    "file_change": ("targetfilename", "previouscreationutctime"),
    "file_executable_detected": ("targetfilename",),
    "file_rename": ("targetfilename", "newname", "oldname"),
    "file_delete": ("targetfilename", "filename", "objectname"),
    "file_access": ("targetfilename", "filename", "objectname"),
    "registry_set": ("targetobject", "objectname"),
    "registry_event": ("targetobject", "objectname"),
    "registry_add": ("targetobject", "objectname"),
    "registry_delete": ("targetobject", "objectname"),
    "registry_rename": ("targetobject", "objectname"),
    "network_connection": ("destinationip", "destaddress", "destinationport"),
    "dns_query": ("queryname",),
    "pipe_created": ("pipename",),
    "create_remote_thread": ("targetimage",),
    "create_stream_hash": ("targetfilename", "hash"),
    "ps_script": ("scriptblocktext",),
    "ps_classic_start": ("data",),
    "ps_classic_provider_start": ("data",),
    "ps_module": ("payload", "scriptblocktext"),
    "process_tampering": ("type",),
    "raw_access_thread": ("device",),
    "sysmon_error": ("description",),
    "wmi_event": ("consumer", "filter", "destination"),
}


def _normalize(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def channel_matches_service(service: str, channel: str) -> bool:
    """Check a Sigma ``service`` against the record's ``Channel``."""

    svc = service.strip().lower()
    if not svc:
        return True
    if not channel:
        # No channel in the record: do not drop the rule, field gating decides.
        return True
    normalized_channel = _normalize(channel)
    if svc in CHANNEL_EQUAL_SERVICES:
        return normalized_channel == _normalize(svc) or normalized_channel == _normalize(
            CHANNEL_ABBREVIATIONS.get(channel.strip().lower(), "")
        )
    aliases = SERVICE_ALIASES.get(svc)
    candidates = aliases if aliases else (svc,)
    for candidate in candidates:
        token = _normalize(candidate)
        if token and token in normalized_channel:
            return True
    # Compound services like ``appxdeployment-server`` or ``bits-client``:
    # the first segment is usually the channel component.
    if "-" in svc:
        head = _normalize(svc.split("-", 1)[0])
        if head and head in normalized_channel:
            return True
    return False


def category_required_fields_present(
    category: str, fields: dict[str, Any]
) -> bool:
    """Whether ``fields`` carries one of the fields required by a category."""

    if not category:
        return True
    required = CATEGORY_REQUIRED_FIELDS.get(category.lower())
    if not required:
        return True
    lowered = {
        str(key).lower()
        for key, value in fields.items()
        if value is not None and str(value).strip()
    }
    return any(field in lowered for field in required)
