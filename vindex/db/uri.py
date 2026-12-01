"""Database URI/config resolution shared by the vendor adapters.

A connection target can come from either:

* a URI (``mysql://user:pass@host:3306/db?ssl_ca=/ca.pem``), or
* a structured configuration mapping (``database.host``, ``database.password``…).

Explicit configuration fields always override URI components, so secrets can
stay in the environment while the rest lives in the URI.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlparse

SUPPORTED_SCHEMES = ("sqlite", "mysql", "postgresql")

# Keys that may be supplied through the ``params`` mapping and consumed by the
# adapters as connection options.
CONNECTION_PARAM_KEYS = {
    "ssl_ca",
    "ssl_cert",
    "ssl_key",
    "ssl_mode",
    "ssl_root_cert",
    "unix_socket",
    "connect_timeout",
    "charset",
    "passfile",
    "application_name",
    "auth_plugin",
    "sslrootcert",
    "sslcert",
    "sslkey",
    "sslmode",
    "statement_cache_size",
}


@dataclass
class ParsedURI:
    """Normalised connection target."""

    scheme: str
    database: str
    username: str | None = None
    password: str | None = None
    host: str | None = None
    port: int | None = None
    params: dict[str, Any] = field(default_factory=dict)

    @property
    def driver_scheme(self) -> str:
        return self.scheme.split("+", 1)[0]

    def param(self, name: str, default: Any = None) -> Any:
        return self.params.get(name, default)


def _normalize_scheme(scheme: str | None) -> str:
    base = (scheme or "").lower().split("+", 1)[0]
    aliases = {"postgres": "postgresql", "mariadb": "mysql", "sqlite": "sqlite"}
    return aliases.get(base, base)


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
    scheme = _normalize_scheme(parsed.scheme)

    if scheme == "sqlite":
        # Follow SQLAlchemy conventions:
        #   sqlite:///relative.db    -> relative path
        #   sqlite:////absolute.db   -> absolute path
        rest = uri.split("://", 1)[1] if "://" in uri else (parsed.path or "")
        database = rest[1:] if rest.startswith("//") or rest.startswith("/") else rest
        return ParsedURI(scheme="sqlite", database=database)

    if scheme not in SUPPORTED_SCHEMES:
        raise ValueError(f"Unsupported database URI scheme: {parsed.scheme!r}")

    params: dict[str, Any] = {key: values[0] for key, values in parse_qs(parsed.query).items()}
    return ParsedURI(
        scheme=scheme,
        database=(parsed.path or "").lstrip("/"),
        username=unquote(parsed.username) if parsed.username else None,
        password=unquote(parsed.password) if parsed.password else None,
        host=parsed.hostname,
        port=parsed.port,
        params=params,
    )


def _read(config: Any, name: str) -> Any:
    """Read a field from a mapping or an object, returning None when absent."""

    if config is None:
        return None
    if isinstance(config, dict):
        return config.get(name)
    return getattr(config, name, None)


def resolve_target(uri: str | None = None, config: Any = None) -> ParsedURI:
    """Resolve a connection target from a URI and/or structured configuration.

    ``config`` may be a :class:`vindex.config.DatabaseConfig` or a plain dict.
    """

    if not uri and config is None:
        raise ValueError("A database URI or configuration is required")

    explicit_type = _read(config, "type")
    if uri:
        target = parse_uri(uri)
    else:
        target = ParsedURI(scheme=_normalize_scheme(explicit_type), database="")

    scheme = _normalize_scheme(explicit_type or target.scheme)
    if scheme and scheme not in SUPPORTED_SCHEMES:
        raise ValueError(f"Unsupported database type: {scheme!r}")

    params: dict[str, Any] = dict(target.params)
    extra = _read(config, "extra_params") or {}
    params.update({key: value for key, value in extra.items() if value is not None})

    for name in CONNECTION_PARAM_KEYS:
        value = _read(config, name)
        if value is not None:
            params[name] = value

    def pick(field_name: str, current: Any) -> Any:
        value = _read(config, field_name)
        return value if value is not None else current

    return ParsedURI(
        scheme=scheme or target.scheme,
        database=pick("database", target.database),
        username=pick("username", target.username),
        password=pick("password", target.password),
        host=pick("host", target.host),
        port=pick("port", target.port),
        params=params,
    )


def build_postgres_dsn(target: ParsedURI) -> str:
    """Build a libpq-style DSN understood by asyncpg.

    Credentials are percent-encoded so passwords may contain ``@``, ``:`` or
    ``/``. A Unix socket is expressed with the ``host`` query parameter.
    """

    user = quote(target.username or "", safe="")
    credentials = user
    if target.password is not None:
        credentials += ":" + quote(target.password, safe="")
    credentials += "@" if credentials else ""

    dsn_params: dict[str, str] = {}
    mappings = {
        "ssl_mode": "sslmode",
        "ssl_root_cert": "sslrootcert",
        "ssl_ca": "sslrootcert",
        "ssl_cert": "sslcert",
        "ssl_key": "sslkey",
        "application_name": "application_name",
        "passfile": "passfile",
    }
    for source, destination in mappings.items():
        value = target.param(source)
        if value is not None and destination not in dsn_params:
            dsn_params[destination] = str(value)

    if target.param("unix_socket"):
        host = str(target.param("unix_socket"))
        dsn_params["host"] = host
    else:
        host = target.host or "localhost"
        if target.port:
            host = f"{host}:{target.port}"

    query = "&".join(f"{key}={value}" for key, value in dsn_params.items())
    dsn = f"postgresql://{credentials}{host}/{target.database}"
    return f"{dsn}?{query}" if query else dsn
