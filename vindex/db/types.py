"""Vendor-independent column type mapping."""

from __future__ import annotations

TEXT = "TEXT"
BINARY = "BINARY"
NUMERIC = "NUMERIC"
TEMPORAL = "TEMPORAL"
BOOLEAN = "BOOLEAN"
JSON = "JSON"
OTHER = "OTHER"

_POSTGRES_TYPES = {
    "text": TEXT,
    "character varying": TEXT,
    "character": TEXT,
    "varchar": TEXT,
    "char": TEXT,
    "citext": TEXT,
    "name": TEXT,
    "bytea": BINARY,
    "bit": BINARY,
    "varbit": BINARY,
    "smallint": NUMERIC,
    "integer": NUMERIC,
    "bigint": NUMERIC,
    "int2": NUMERIC,
    "int4": NUMERIC,
    "int8": NUMERIC,
    "numeric": NUMERIC,
    "decimal": NUMERIC,
    "real": NUMERIC,
    "double precision": NUMERIC,
    "money": NUMERIC,
    "boolean": BOOLEAN,
    "bool": BOOLEAN,
    "date": TEMPORAL,
    "time": TEMPORAL,
    "timetz": TEMPORAL,
    "timestamp": TEMPORAL,
    "timestamptz": TEMPORAL,
    "timestamp with time zone": TEMPORAL,
    "timestamp without time zone": TEMPORAL,
    "time with time zone": TEMPORAL,
    "time without time zone": TEMPORAL,
    "interval": TEMPORAL,
    "json": JSON,
    "jsonb": JSON,
}

_MYSQL_TYPES = {
    "char": TEXT,
    "varchar": TEXT,
    "tinytext": TEXT,
    "text": TEXT,
    "mediumtext": TEXT,
    "longtext": TEXT,
    "enum": TEXT,
    "set": TEXT,
    "binary": BINARY,
    "varbinary": BINARY,
    "tinyblob": BINARY,
    "blob": BINARY,
    "mediumblob": BINARY,
    "longblob": BINARY,
    "tinyint": NUMERIC,
    "smallint": NUMERIC,
    "mediumint": NUMERIC,
    "int": NUMERIC,
    "integer": NUMERIC,
    "bigint": NUMERIC,
    "decimal": NUMERIC,
    "numeric": NUMERIC,
    "float": NUMERIC,
    "double": NUMERIC,
    "bit": NUMERIC,
    "year": NUMERIC,
    "boolean": BOOLEAN,
    "bool": BOOLEAN,
    "date": TEMPORAL,
    "datetime": TEMPORAL,
    "timestamp": TEMPORAL,
    "time": TEMPORAL,
    "json": JSON,
}


def _base_type(raw: str) -> str:
    """Return the type name without length/precision/unsigned qualifiers."""

    value = raw.strip().lower()
    for separator in ("(", " "):
        if separator in value:
            value = value.split(separator, 1)[0]
    return value


def map_generic_type(vendor: str, raw_type: str) -> str:
    """Map a vendor-specific column type to the Vindex generic type."""

    if not raw_type:
        return OTHER

    normalized = raw_type.strip().lower()
    base = _base_type(raw_type)

    if vendor == "postgresql":
        if normalized in _POSTGRES_TYPES:
            return _POSTGRES_TYPES[normalized]
        if normalized == "tinyint" and normalized.endswith("(1)"):
            return BOOLEAN
        return _POSTGRES_TYPES.get(base, OTHER)

    if vendor == "mysql":
        if base == "tinyint" and normalized.startswith("tinyint(1)"):
            return BOOLEAN
        return _MYSQL_TYPES.get(base, OTHER)

    if vendor == "sqlite":
        # SQLite uses type affinity; treat anything containing these tokens.
        if any(token in normalized for token in ("char", "clob", "text")):
            return TEXT
        if "blob" in normalized or "binary" in normalized:
            return BINARY
        if any(token in normalized for token in ("int", "real", "floa", "doub", "num", "dec")):
            return NUMERIC
        if "bool" in normalized:
            return BOOLEAN
        if any(token in normalized for token in ("date", "time")):
            return TEMPORAL
        if "json" in normalized:
            return JSON
        return OTHER

    return OTHER
