"""IOC data models."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


class IOCType:
    HASH_MD5 = "hash_md5"
    HASH_SHA1 = "hash_sha1"
    HASH_SHA256 = "hash_sha256"
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    FILENAME = "filename"
    EMAIL = "email"
    USER_AGENT = "user_agent"
    CIDR = "cidr"
    REGEX = "regex"


@dataclass
class IOCEntry:
    """A single indicator of compromise."""

    type: str
    value: str
    source: str
    tags: list[str] = field(default_factory=list)
    severity: str = "MEDIUM"
    meta: dict[str, Any] = field(default_factory=dict)

    @property
    def is_exact(self) -> bool:
        """True if the IOC matches by exact equality rather than substring."""

        return self.type in (
            IOCType.HASH_MD5,
            IOCType.HASH_SHA1,
            IOCType.HASH_SHA256,
            IOCType.IPV4,
            IOCType.IPV6,
        )
