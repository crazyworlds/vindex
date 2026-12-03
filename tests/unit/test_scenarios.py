"""Tests for read-only SQL correlation scenarios."""

from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path

import pytest

from vindex.config import ScenarioConfig, VindexSettings
from vindex.db.factory import create_database
from vindex.exceptions import VindexError
from vindex.scenarios import ScenarioEngine, ScenarioLoader, resolve_tables, validate_query

PACKS = Path(__file__).resolve().parents[2] / "rules" / "internal" / "scenarios"


def _settings(dirs: list[str] | None = None, inline: list[dict] | None = None) -> VindexSettings:
    return VindexSettings.model_validate(
        {
            "scenarios": {
                "dirs": dirs if dirs is not None else [str(PACKS)],
                "inline": inline or [],
            }
        }
    )


def _database(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path))
    conn.executescript(
        """
        CREATE TABLE wp_users (
            ID INTEGER PRIMARY KEY,
            user_login TEXT,
            user_email TEXT,
            user_registered TEXT
        );
        CREATE TABLE wp_usermeta (
            umeta_id INTEGER PRIMARY KEY,
            user_id INTEGER,
            meta_key TEXT,
            meta_value TEXT
        );
        INSERT INTO wp_users VALUES
            (1, 'admin', 'admin@example.test', datetime('now', '-100 days')),
            (2, 'backdoor', 'evil@example.test', datetime('now', '-2 days'));
        INSERT INTO wp_usermeta VALUES
            (1, 1, 'wp_capabilities', 'a:1:{s:13:"administrator";b:1;}'),
            (2, 2, 'wp_capabilities', 'a:1:{s:13:"administrator";b:1;}'),
            (3, 2, 'wp_user_level', '10');
        """
    )
    conn.commit()
    return conn


def test_table_alias_resolution_with_prefixes():
    resolved, missing, ambiguous = resolve_tables(
        {"users": "users", "usermeta": "usermeta"},
        ["wp_users", "wp_usermeta", "wp_posts"],
    )
    assert resolved == {"users": "wp_users", "usermeta": "wp_usermeta"}
    assert missing == []
    assert ambiguous == {}


def test_ambiguous_alias_is_reported():
    resolved, _, ambiguous = resolve_tables(
        {"users": "users"}, ["wp_users", "db_users"]
    )
    assert resolved == {}
    assert ambiguous == {"users": ["db_users", "wp_users"]}


def test_shortest_suffix_match_wins():
    resolved, _, ambiguous = resolve_tables(
        {"users": "users"}, ["app_users", "app_action_logs_users"]
    )
    assert resolved == {"users": "app_users"}
    assert ambiguous == {}


def test_scenario_loader_reads_pack_and_inline(tmp_path):
    inline = [
        {
            "name": "custom hunt",
            "description": "inline scenario",
            "query": "SELECT 1 AS one",
            "tables": {},
        }
    ]
    scenarios = ScenarioLoader.load(_settings(inline=inline))
    names = {scenario.name for scenario in scenarios}
    assert "WordPress administrator accounts" in names
    assert "custom hunt" in names
    custom = next(s for s in scenarios if s.name == "custom hunt")
    assert custom.source == "config"


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE wp_users SET user_login = 'x'",
        "DELETE FROM wp_users",
        "SELECT 1; DROP TABLE wp_users",
        "SELECT * FROM wp_users -- trailing comment",
        "SELECT * INTO backup FROM wp_users",
        "SELECT load_file('/etc/passwd')",
    ],
)
def test_validation_rejects_non_read_only(sql):
    with pytest.raises(VindexError):
        validate_query(sql)


def test_validation_accepts_select_and_with():
    assert validate_query("SELECT 1") == "SELECT 1"
    assert validate_query("WITH x AS (SELECT 1) SELECT * FROM x") == (
        "WITH x AS (SELECT 1) SELECT * FROM x"
    )
    assert validate_query("SELECT 'update; delete' AS text") == (
        "SELECT 'update; delete' AS text"
    )


def test_wordpress_scenario_lists_all_administrators_without_time_window(tmp_path):
    db_file = tmp_path / "wp.db"
    _database(db_file).close()

    async def run():
        database = create_database(uri=f"sqlite:///{db_file}")
        connection = await database.connect(uri=f"sqlite:///{db_file}")
        try:
            scenario = next(
                s
                for s in ScenarioLoader.load(_settings())
                if s.name == "WordPress administrator accounts"
            )
            engine = ScenarioEngine(database)
            outcome = await engine.run(
                connection, scenario, ["wp_users", "wp_usermeta"]
            )
            return outcome
        finally:
            await connection.close()

    outcome = asyncio.run(run())
    assert outcome.error is None
    # No time window: the old admin and the recent backdoor are both reported,
    # with their creation date for triage.
    logins = sorted(match.matched_data["login"] for match in outcome.matches)
    assert logins == ["admin", "backdoor"]
    assert all(match.matched_data["registered"] for match in outcome.matches)
    assert all(match.rule_type == "SCENARIO" for match in outcome.matches)
    assert outcome.matches[0].rule_id == "scenario:WordPress administrator accounts"


def test_scenario_is_skipped_when_table_is_missing(tmp_path):
    db_file = tmp_path / "empty.db"
    sqlite3.connect(str(db_file)).close()

    async def run():
        database = create_database(uri=f"sqlite:///{db_file}")
        connection = await database.connect(uri=f"sqlite:///{db_file}")
        try:
            scenario = ScenarioConfig(
                name="needs tables",
                tables={"users": "users", "usermeta": "usermeta"},
                query="SELECT * FROM {users}",
            )
            engine = ScenarioEngine(database)
            return await engine.run(connection, scenario, ["other"])
        finally:
            await connection.close()

    outcome = asyncio.run(run())
    assert outcome.skipped is True
    assert outcome.matches == []


def test_inline_scenario_respects_limit(tmp_path):
    db_file = tmp_path / "numbers.db"
    conn = sqlite3.connect(str(db_file))
    conn.execute("CREATE TABLE numbers (n INTEGER)")
    conn.executemany("INSERT INTO numbers VALUES (?)", [(i,) for i in range(10)])
    conn.commit()
    conn.close()

    async def run():
        database = create_database(uri=f"sqlite:///{db_file}")
        connection = await database.connect(uri=f"sqlite:///{db_file}")
        try:
            scenario = ScenarioConfig(
                name="limited",
                tables={"numbers": "numbers"},
                query="SELECT n FROM {numbers}",
                limit=3,
            )
            return await ScenarioEngine(database).run(connection, scenario, ["numbers"])
        finally:
            await connection.close()

    outcome = asyncio.run(run())
    assert outcome.error is None
    assert len(outcome.matches) == 3
