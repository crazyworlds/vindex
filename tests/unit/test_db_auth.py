"""Unit tests for connection target resolution and authentication options."""

from __future__ import annotations

import pytest

from vindex.config import DatabaseConfig
from vindex.db.mysql import _connect_kwargs
from vindex.db.uri import build_postgres_dsn, resolve_target


def test_uri_only_is_parsed():
    target = resolve_target("mysql://alice:secret@db:3307/app")
    assert target.scheme == "mysql"
    assert target.host == "db"
    assert target.port == 3307
    assert target.username == "alice"
    assert target.password == "secret"
    assert target.database == "app"


def test_config_fields_override_uri():
    config = DatabaseConfig(
        uri="mysql://alice@db:3306/app",
        password="from-config",
        database="other",
    )
    target = resolve_target(config.uri, config)
    assert target.username == "alice"
    assert target.password == "from-config"
    assert target.database == "other"
    assert target.host == "db"


def test_config_only_needs_type():
    config = DatabaseConfig(
        type="postgresql",
        host="pg.internal",
        port=5433,
        username="vindex",
        password="hunter2",
        database="app",
    )
    target = resolve_target(None, config)
    assert target.scheme == "postgresql"
    assert build_postgres_dsn(target) == "postgresql://vindex:hunter2@pg.internal:5433/app"


def test_unknown_type_is_rejected():
    with pytest.raises(ValueError):
        resolve_target(None, DatabaseConfig(type="mongodb", database="x"))


def test_missing_target_is_rejected():
    with pytest.raises(ValueError):
        resolve_target(None, None)


def test_ssl_and_transport_params_are_merged():
    config = DatabaseConfig(
        uri="postgresql://pg/app?sslmode=prefer",
        ssl_mode="verify-full",
        ssl_root_cert="/etc/ssl/root.pem",
        connect_timeout=15,
    )
    target = resolve_target(config.uri, config)
    assert target.params["sslmode"] == "prefer"  # from the URI
    assert target.params["ssl_mode"] == "verify-full"  # explicit wins
    assert target.params["ssl_root_cert"] == "/etc/ssl/root.pem"
    assert target.params["connect_timeout"] == 15


def test_postgres_dsn_encodes_credentials():
    config = DatabaseConfig(
        type="postgresql",
        host="pg",
        username="user@corp",
        password="p@ss:word/1",
        database="app",
    )
    dsn = build_postgres_dsn(resolve_target(None, config))
    assert dsn == "postgresql://user%40corp:p%40ss%3Aword%2F1@pg/app"


def test_postgres_dsn_ssl_options():
    config = DatabaseConfig(
        type="postgresql",
        host="pg",
        database="app",
        ssl_mode="verify-full",
        ssl_ca="/ca.pem",
        ssl_cert="/cert.pem",
        ssl_key="/key.pem",
    )
    dsn = build_postgres_dsn(resolve_target(None, config))
    assert "sslmode=verify-full" in dsn
    assert "sslrootcert=/ca.pem" in dsn
    assert "sslcert=/cert.pem" in dsn
    assert "sslkey=/key.pem" in dsn


def test_postgres_dsn_unix_socket():
    config = DatabaseConfig(
        type="postgresql", unix_socket="/var/run/postgresql", database="app"
    )
    dsn = build_postgres_dsn(resolve_target(None, config))
    assert "host=/var/run/postgresql" in dsn


def test_postgres_dsn_without_credentials():
    config = DatabaseConfig(type="postgresql", host="pg", database="app")
    assert build_postgres_dsn(resolve_target(None, config)) == "postgresql://pg/app"


def test_mysql_connect_kwargs_tcp():
    config = DatabaseConfig(
        type="mysql",
        host="db",
        port=3307,
        username="alice",
        password="secret",
        database="app",
    )
    kwargs = _connect_kwargs(resolve_target(None, config))
    assert kwargs["host"] == "db"
    assert kwargs["port"] == 3307
    assert kwargs["user"] == "alice"
    assert kwargs["password"] == "secret"
    assert kwargs["db"] == "app"
    assert kwargs["autocommit"] is True
    assert "ssl" not in kwargs


def test_mysql_connect_kwargs_unix_socket_and_ssl():
    config = DatabaseConfig(
        type="mysql",
        unix_socket="/var/run/mysqld/mysqld.sock",
        database="app",
        ssl_ca="/ca.pem",
        ssl_cert="/cert.pem",
        ssl_key="/key.pem",
        connect_timeout=5,
        charset="utf8",
        extra_params={"auth_plugin": "mysql_native_password"},
    )
    kwargs = _connect_kwargs(resolve_target(None, config))
    assert kwargs["unix_socket"] == "/var/run/mysqld/mysqld.sock"
    assert "host" not in kwargs
    assert kwargs["ssl"] == {"ca": "/ca.pem", "cert": "/cert.pem", "key": "/key.pem"}
    assert kwargs["connect_timeout"] == 5
    assert kwargs["charset"] == "utf8"
    assert kwargs["auth_plugin"] == "mysql_native_password"


def test_mysql_uri_ssl_params_are_used():
    target = resolve_target("mysql://u:p@db/app?ssl_ca=/ca.pem")
    kwargs = _connect_kwargs(target)
    assert kwargs["ssl"] == {"ca": "/ca.pem"}
