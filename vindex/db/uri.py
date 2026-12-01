"""Database URI parsing shared by the vendor adapters."""

from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import parse_qs, unquote, urlparse

SUPPORTED_SCHEMES = ("sqlite", "mysql", "postgresql")


@dataclass
class ParsedURI:
    """Normalised components of a database URI."""

    scheme: str
    database: str
    username: str | None = None
    password: str | None = None
    host: str | None = None
    port: int | None = None
    params: dict[str, str] = field(default_factory=dict)

    @property
    def driver_scheme(self) -> str:
        return self.scheme.split("+", 1)[0]


def parse_uri(uri: str) -> ParsedURI:
    """Parse a database URI into its components.

    Accepted forms::

        sqlite:///relative.db
        sqlite:////absolute/path.db
        mysql://user:pass@host:3306/db
        postgresql://user:pass@host:5432/db?sslmode=require

    Raises:
        ValueError: if the scheme is not supported.
    """

    parsed = urlparse(uri)
    scheme = (parsed.scheme or "").lower()

    if scheme.startswith("sqlite"):
        # Follow SQLAlchemy conventions:
        #   sqlite:///relative.db    -> relative path
        #   sqlite:////absolute.db   -> absolute path
        rest = uri.split("://", 1)[1] if "://" in uri else (parsed.path or "")
        if rest.startswith("//"):
            database = rest[1:]
        elif rest.startswith("/"):
            database = rest[1:]
        else:
            database = rest
        return ParsedURI(scheme="sqlite", database=database)

    driver_scheme = scheme.split("+", 1)[0]
    if driver_scheme not in SUPPORTED_SCHEMES:
        raise ValueError(f"Unsupported database URI scheme: {scheme!r}")

    params = {key: values[0] for key, values in parse_qs(parsed.query).items()}
    return ParsedURI(
        scheme=scheme,
        database=(parsed.path or "").lstrip("/"),
        username=unquote(parsed.username) if parsed.username else None,
        password=unquote(parsed.password) if parsed.password else None,
        host=parsed.hostname,
        port=parsed.port,
        params=params,
    )
