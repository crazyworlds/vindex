"""Unit tests for URI parsing and generic column-type mapping."""

from __future__ import annotations

import pytest

from vindex.db.types import map_generic_type
from vindex.db.uri import parse_uri


def test_parse_sqlite_uri():
    parsed = parse_uri("sqlite:////var/lib/vindex/target.db")
    assert parsed.scheme == "sqlite"
    assert parsed.database == "/var/lib/vindex/target.db"


def test_parse_postgres_uri():
    parsed = parse_uri("postgresql://alice:s3cret@db.internal:5433/app?sslmode=require")
    assert parsed.scheme == "postgresql"
    assert parsed.username == "alice"
    assert parsed.password == "s3cret"
    assert parsed.host == "db.internal"
    assert parsed.port == 5433
    assert parsed.database == "app"
    assert parsed.params["sslmode"] == "require"


def test_parse_mysql_uri_with_encoded_password():
    parsed = parse_uri("mysql://root:p%40ss@127.0.0.1:3307/shop")
    assert parsed.password == "p@ss"
    assert parsed.port == 3307
    assert parsed.database == "shop"


def test_parse_uri_rejects_unknown_scheme():
    with pytest.raises(ValueError):
        parse_uri("mongodb://localhost/db")


def test_map_postgres_types():
    assert map_generic_type("postgresql", "text") == "TEXT"
    assert map_generic_type("postgresql", "character varying") == "TEXT"
    assert map_generic_type("postgresql", "bytea") == "BINARY"
    assert map_generic_type("postgresql", "bigint") == "NUMERIC"
    assert map_generic_type("postgresql", "boolean") == "BOOLEAN"
    assert map_generic_type("postgresql", "timestamp with time zone") == "TEMPORAL"
    assert map_generic_type("postgresql", "jsonb") == "JSON"
    assert map_generic_type("postgresql", "uuid") == "OTHER"


def test_map_mysql_types():
    assert map_generic_type("mysql", "varchar(255)") == "TEXT"
    assert map_generic_type("mysql", "longtext") == "TEXT"
    assert map_generic_type("mysql", "blob") == "BINARY"
    assert map_generic_type("mysql", "int unsigned") == "NUMERIC"
    assert map_generic_type("mysql", "tinyint(1)") == "BOOLEAN"
    assert map_generic_type("mysql", "datetime") == "TEMPORAL"
    assert map_generic_type("mysql", "json") == "JSON"


def test_map_type_is_case_insensitive():
    assert map_generic_type("postgresql", "TEXT") == "TEXT"
    assert map_generic_type("mysql", "VARCHAR(10)") == "TEXT"


def test_rewrite_placeholders_for_postgresql():
    """Translated filters use '?'; asyncpg needs $1..$n positional markers."""

    from vindex.db.postgresql import _rewrite_placeholders

    sql = '("note" LIKE ? ESCAPE \'!\') OR ("email" = ?)'
    assert _rewrite_placeholders(sql, 0) == (
        '("note" LIKE $1 ESCAPE \'!\') OR ("email" = $2)'
    )


def test_rewrite_placeholders_preserves_text_outside_markers():
    from vindex.db.postgresql import _rewrite_placeholders

    assert _rewrite_placeholders("", 0) == ""
    assert _rewrite_placeholders("1 = 1", 0) == "1 = 1"
