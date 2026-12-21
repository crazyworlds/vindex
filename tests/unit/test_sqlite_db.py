"""Unit tests for the unified SQLite output database (SQLiteOutputDB)."""

from __future__ import annotations

from vindex.output.sqlite_db import SQLiteOutputDB


def _make_db(tmp_path):
    return SQLiteOutputDB(tmp_path / "out.sqlite")


def test_create_and_get_scan(tmp_path):
    db = _make_db(tmp_path)
    try:
        db.create_scan("s1", "/tmp/target", "files", rule_pack="rp", config_hash="ch")
        scan = db.get_scan("s1")
        assert scan is not None
        assert scan["id"] == "s1"
        assert scan["target"] == "/tmp/target"
        assert scan["target_type"] == "files"
        assert scan["status"] == "running"
        assert scan["rule_pack"] == "rp"
        assert scan["config_hash"] == "ch"
    finally:
        db.close()


def test_get_scan_missing(tmp_path):
    db = _make_db(tmp_path)
    try:
        assert db.get_scan("nope") is None
    finally:
        db.close()


def test_finalize_and_list_scans(tmp_path):
    db = _make_db(tmp_path)
    try:
        db.create_scan("s1", "/tmp/target", "files")
        db.create_scan("s2", "/tmp/target2", "db")
        db.finalize_scan("s1", status="completed", total_files=10, total_matches=3)
        db.finalize_scan("s2", status="failed", total_files=1, total_matches=0,
                         error_message="boom")

        scans = db.list_scans()
        assert len(scans) == 2
        assert scans[0]["id"] == "s2"  # started later -> first in DESC order? not guaranteed equal times
        ids = {s["id"] for s in scans}
        assert ids == {"s1", "s2"}

        s1 = db.get_scan("s1")
        assert s1["status"] == "completed"
        assert s1["total_files"] == 10
        assert s1["total_matches"] == 3
        assert s1["finished_at"] is not None

        s2 = db.get_scan("s2")
        assert s2["status"] == "failed"
        assert s2["error_message"] == "boom"
    finally:
        db.close()


def test_insert_and_get_findings(tmp_path):
    db = _make_db(tmp_path)
    try:
        db.create_scan("s1", "/tmp/target", "files")
        findings = [
            {
                "rule_id": "r1",
                "rule_type": "DSL",
                "rule_name": "sensitive_col",
                "severity": "HIGH",
                "tags": ["pii"],
                "meta": {"db": "m"},
                "matched_data": {"col": "ssn"},
                "row_pk": 42,
                "table_name": "users",
                "origin": "db",
                "timestamp": "2026-01-01T00:00:00+00:00",
                "source_file": "",
            },
            {
                "rule_id": "r2",
                "rule_type": "DSL",
                "rule_name": "weak_pw",
                "severity": "MEDIUM",
                "tags": [],
                "meta": {},
                "matched_data": {},
                "row_pk": None,
                "table_name": "users",
                "origin": "db",
                "timestamp": None,
                "source_file": "",
            },
        ]
        n = db.insert_findings("s1", findings)
        assert n == 2

        rows = db.get_findings_by_scan("s1")
        assert len(rows) == 2
        assert rows[0]["rule_id"] == "r1"
        assert rows[0]["severity"] == "HIGH"
        assert rows[0]["table_name"] == "users"
        assert rows[0]["row_pk"] == "42"
        assert rows[1]["rule_id"] == "r2"
        assert rows[1]["row_pk"] is None

    finally:
        db.close()


def test_get_findings_filters(tmp_path):
    db = _make_db(tmp_path)
    try:
        db.create_scan("s1", "/tmp/target", "files")
        db.insert_findings("s1", [
            {"rule_id": "r1", "rule_type": "DSL", "rule_name": "a", "severity": "HIGH",
             "tags": [], "meta": {}, "matched_data": {}, "row_pk": 1, "table_name": "t",
             "origin": "db", "timestamp": None, "source_file": ""},
            {"rule_id": "r2", "rule_type": "DSL", "rule_name": "b", "severity": "LOW",
             "tags": [], "meta": {}, "matched_data": {}, "row_pk": 2, "table_name": "t",
             "origin": "db", "timestamp": None, "source_file": ""},
        ])
        high = db.get_findings_by_scan("s1", severity="HIGH")
        assert len(high) == 1
        assert high[0]["rule_id"] == "r1"

        by_rule = db.get_findings_by_scan("s1", rule_id="r2")
        assert len(by_rule) == 1
        assert by_rule[0]["rule_id"] == "r2"

        limited = db.get_findings_by_scan("s1", limit=1)
        assert len(limited) == 1
    finally:
        db.close()


def test_get_scan_stats(tmp_path):
    db = _make_db(tmp_path)
    try:
        db.create_scan("s1", "/tmp/target", "files")
        db.insert_findings("s1", [
            {"rule_id": "r1", "rule_type": "DSL", "rule_name": "a", "severity": "HIGH",
             "tags": [], "meta": {}, "matched_data": {}, "row_pk": 1, "table_name": "t",
             "origin": "db", "timestamp": None, "source_file": ""},
            {"rule_id": "r2", "rule_type": "DSL", "rule_name": "b", "severity": "LOW",
             "tags": [], "meta": {}, "matched_data": {}, "row_pk": 2, "table_name": "t",
             "origin": "db", "timestamp": None, "source_file": ""},
            {"rule_id": "r3", "rule_type": "YARA", "rule_name": "c", "severity": "HIGH",
             "tags": [], "meta": {}, "matched_data": {}, "row_pk": 3, "table_name": "t",
             "origin": "db", "timestamp": None, "source_file": ""},
        ])
        stats = db.get_scan_stats("s1")
        assert stats["total"] == 3
        assert stats["by_severity"] == {"HIGH": 2, "LOW": 1}
        assert len(stats["by_rule"]) == 3
    finally:
        db.close()


def test_iocs_insert_and_get(tmp_path):
    db = _make_db(tmp_path)
    try:
        db.create_scan("s1", "/tmp/target", "files")
        iocs = [
            {"ioc_type": "ipv4", "value": "1.2.3.4", "source": "net",
             "tags": ["c2"], "severity": "HIGH", "meta": {"port": 443}},
            {"ioc_type": "hash_sha256", "value": "abc123", "source": "file",
             "tags": [], "severity": "MEDIUM", "meta": {}},
            {"ioc_type": "ipv4", "value": "1.2.3.4", "source": "net",
             "tags": ["c2"], "severity": "HIGH", "meta": {"port": 443}},  # dup
        ]
        n = db.insert_iocs("s1", iocs)
        assert n == 2  # deduped

        rows = db.get_iocs_by_scan("s1")
        assert len(rows) == 2
        vals = {r["value"] for r in rows}
        assert vals == {"1.2.3.4", "abc123"}
    finally:
        db.close()


def test_timeline_insert_and_get(tmp_path):
    db = _make_db(tmp_path)
    try:
        db.create_scan("s1", "/tmp/target", "files")
        events = [
            {"datetime": "2026-01-01T00:00:00Z", "message": "login",
             "host": "h1", "user": "alice", "source_file": "/var/log/auth.log"},
            {"datetime": "2026-01-01T00:01:00Z", "message": "logout",
             "host": "h1", "user": "alice", "source_file": "/var/log/auth.log"},
        ]
        n = db.insert_timeline_events("s1", events)
        assert n == 2

        rows = db.get_timeline_by_scan("s1")
        assert len(rows) == 2
        assert rows[0]["message"] == "login"
        assert rows[1]["message"] == "logout"
    finally:
        db.close()


def test_artifacts_insert_and_get(tmp_path):
    db = _make_db(tmp_path)
    try:
        db.create_scan("s1", "/tmp/target", "files")
        db.insert_artifact("s1", "report", "/tmp/report.html", "html")
        db.insert_artifact("s1", "ioc", "/tmp/iocs.csv", "csv")

        rows = db.get_artifacts_by_scan("s1")
        assert len(rows) == 2
        kinds = {r["kind"] for r in rows}
        assert kinds == {"report", "ioc"}
    finally:
        db.close()


def test_checkpoint_save_load_list_delete(tmp_path):
    db = _make_db(tmp_path)
    try:
        db.create_scan("s1", "/tmp/target", "files")
        db.create_scan("s2", "/tmp/target2", "files")
        db.save_checkpoint("s1", "users", None, {"id": 42}, 100, 100)
        db.save_checkpoint("s1", "orders", None, None, 0, 5)
        db.save_checkpoint("s2", "users", None, {"id": 1}, 10, 10)

        row = db.load_checkpoint("s1", "users", None)
        assert row is not None
        assert row["last_pk"] == {"id": 42}
        assert row["rows_processed"] == 100

        assert db.load_checkpoint("s1", "missing", None) is None

        all_cps = db.list_checkpoints()
        assert len(all_cps) == 3
        s1_cps = db.list_checkpoints("s1")
        assert len(s1_cps) == 2

        removed = db.delete_checkpoints("s1")
        assert removed == 2
        assert db.load_checkpoint("s1", "users", None) is None
        assert db.load_checkpoint("s2", "users", None) is not None
    finally:
        db.close()


def test_delete_scan_cascade(tmp_path):
    db = _make_db(tmp_path)
    try:
        db.create_scan("s1", "/tmp/target", "files")
        db.insert_findings("s1", [
            {"rule_id": "r1", "rule_type": "DSL", "rule_name": "a", "severity": "HIGH",
             "tags": [], "meta": {}, "matched_data": {}, "row_pk": 1, "table_name": "t",
             "origin": "db", "timestamp": None, "source_file": ""},
        ])
        db.insert_iocs("s1", [
            {"ioc_type": "ipv4", "value": "1.2.3.4", "source": "net",
             "tags": [], "severity": "HIGH", "meta": {}},
        ])
        db.insert_timeline_events("s1", [
            {"datetime": "2026-01-01T00:00:00Z", "message": "m",
             "host": "h", "user": "u", "source_file": ""},
        ])
        db.insert_artifact("s1", "report", "/tmp/r.html", "html")
        db.save_checkpoint("s1", "users", None, None, 0, 1)
        db.insert_scan_results("s1", [{"table": "files", "rows_scanned": 3}])

        assert len(db.get_findings_by_scan("s1")) == 1
        assert len(db.get_iocs_by_scan("s1")) == 1
        assert len(db.get_timeline_by_scan("s1")) == 1
        assert len(db.get_artifacts_by_scan("s1")) == 1
        assert db.load_checkpoint("s1", "users", None) is not None

        removed = db.delete_scan("s1")
        assert removed == 1

        assert db.get_scan("s1") is None
        assert len(db.get_findings_by_scan("s1")) == 0
        assert len(db.get_iocs_by_scan("s1")) == 0
        assert len(db.get_timeline_by_scan("s1")) == 0
        assert len(db.get_artifacts_by_scan("s1")) == 0
        assert db.get_scan_results("s1") == []
        assert db.load_checkpoint("s1", "users", None) is None

        # deleting missing returns 0
        assert db.delete_scan("s1") == 0
    finally:
        db.close()


def test_user_version(tmp_path):
    db = _make_db(tmp_path)
    try:
        assert db.user_version == 5
        assert db.schema_version == 5
    finally:
        db.close()


def test_schema_migrations_admin_table(tmp_path):
    from vindex.branding import __version__

    db = _make_db(tmp_path)
    try:
        migrations = db.list_schema_migrations()
        assert [row["version"] for row in migrations] == [1, 2, 3, 4, 5]
        assert migrations[-1]["version"] == db.user_version
        assert all(row["description"] for row in migrations)
        assert migrations[-1]["app_version"] == __version__
        assert all(row["applied_at"] for row in migrations)
    finally:
        db.close()


def test_scan_engine_and_rules_version(tmp_path):
    from vindex.branding import __version__

    db = _make_db(tmp_path)
    try:
        db.create_scan(
            "s1",
            "/tmp/target",
            "files",
            engine_version="1.2.3",
            rules_version="rules-abc",
            app_version=__version__,
        )
        scan = db.get_scan("s1")
        assert scan is not None
        assert scan["engine_version"] == "1.2.3"
        assert scan["rules_version"] == "rules-abc"
        assert scan["app_version"] == __version__
        listed = db.list_scans()
        assert listed[0]["engine_version"] == "1.2.3"
        assert listed[0]["rules_version"] == "rules-abc"
        assert listed[0]["app_version"] == __version__
    finally:
        db.close()


def test_scan_results_telemetry_round_trip(tmp_path):
    db = _make_db(tmp_path)
    try:
        db.create_scan("s1", "/t", "files,logs,evtx")
        inserted = db.insert_scan_results(
            "s1",
            [
                {
                    "table": "files",
                    "schema": None,
                    "rows_scanned": 78,
                    "columns_scanned": 0,
                    "bytes_scanned": 553_851_392,
                    "files_scanned": 78,
                    "duration": 159.0,
                    "errors_count": 1,
                },
                {
                    "table": "logs",
                    "schema": None,
                    "rows_scanned": 8_902_843,
                    "files_scanned": 75,
                    "bytes_scanned": 1_234_567,
                    "duration": 2313.9,
                    "errors_count": 0,
                },
                {"table": "external:firewall", "rows_scanned": 10},
            ],
        )
        assert inserted == 3
        rows = db.get_scan_results("s1")
        assert [row["table_name"] for row in rows] == [
            "files",
            "logs",
            "external:firewall",
        ]
        files = rows[0]
        assert files["rows_scanned"] == 78
        assert files["bytes_scanned"] == 553_851_392
        assert files["files_scanned"] == 78
        assert files["duration"] == 159.0
        assert files["errors_count"] == 1
    finally:
        db.close()


def test_file_scan_cache_lookup_and_reuse(tmp_path):
    db = _make_db(tmp_path)
    try:
        db.create_scan("s1", "/tmp/target", "files")
        db.record_file_scan(
            "s1", "/tmp/a.bin", "hash-a", "eng-1", "rules-1", findings_count=2
        )

        # A scan that has not completed cannot be reused.
        assert db.lookup_file_scan("/tmp/a.bin", "hash-a", "eng-1", "rules-1") is None

        db.finalize_scan("s1", status="completed")
        hit = db.lookup_file_scan("/tmp/a.bin", "hash-a", "eng-1", "rules-1")
        assert hit is not None
        assert hit["scan_id"] == "s1"
        assert hit["findings_count"] == 2

        # Any part of the key mismatching is a miss.
        assert db.lookup_file_scan("/tmp/other.bin", "hash-a", "eng-1", "rules-1") is None
        assert db.lookup_file_scan("/tmp/a.bin", "hash-b", "eng-1", "rules-1") is None
        assert db.lookup_file_scan("/tmp/a.bin", "hash-a", "eng-2", "rules-1") is None
        assert db.lookup_file_scan("/tmp/a.bin", "hash-a", "eng-1", "rules-2") is None

        # A later scan points back at the original scan that actually scanned it.
        db.create_scan("s2", "/tmp/target", "files")
        db.record_file_scan(
            "s2",
            "/tmp/a.bin",
            "hash-a",
            "eng-1",
            "rules-1",
            reused_from_scan="s1",
            findings_count=2,
        )
        db.finalize_scan("s2", status="completed")
        hit = db.lookup_file_scan("/tmp/a.bin", "hash-a", "eng-1", "rules-1")
        assert hit is not None
        assert hit["scan_id"] == "s1"

        rows = db.get_file_scans_by_scan("s2")
        assert len(rows) == 1
        assert rows[0]["reused_from_scan"] == "s1"

        # Deleting the scan removes its file cache rows too.
        db.delete_scan("s2")
        assert db.get_file_scans_by_scan("s2") == []
    finally:
        db.close()


def test_migration_adds_version_columns(tmp_path):
    import sqlite3

    path = tmp_path / "old.sqlite"
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE scans (
            id TEXT PRIMARY KEY,
            started_at TEXT NOT NULL,
            finished_at TEXT,
            target TEXT NOT NULL,
            target_type TEXT NOT NULL,
            status TEXT NOT NULL,
            rule_pack TEXT,
            config_hash TEXT,
            total_files INTEGER DEFAULT 0,
            total_matches INTEGER DEFAULT 0,
            error_message TEXT,
            created_at TEXT DEFAULT (datetime('now'))
        );
        PRAGMA user_version = 1;
        """
    )
    conn.commit()
    conn.close()

    db = SQLiteOutputDB(path)
    try:
        assert db.user_version == 5
        migrations = db.list_schema_migrations()
        assert [row["version"] for row in migrations] == [1, 2, 3, 4, 5]
        # Historical versions have no invented app version; the migration
        # applied by this run records the running application version.
        assert migrations[0]["app_version"] is None
        assert migrations[-1]["app_version"] is not None
        db.create_scan(
            "s1", "/tmp/target", "files", engine_version="eng", rules_version="rules"
        )
        scan = db.get_scan("s1")
        assert scan is not None
        assert scan["engine_version"] == "eng"
        assert scan["rules_version"] == "rules"
        assert scan["app_version"] is None
        db.record_file_scan("s1", "/tmp/a", "h", "eng", "rules")
        db.finalize_scan("s1", status="completed")
        assert db.lookup_file_scan("/tmp/a", "h", "eng", "rules")["scan_id"] == "s1"
    finally:
        db.close()


def test_migration_rebuilds_v2_file_scans(tmp_path):
    import sqlite3

    path = tmp_path / "v2.sqlite"
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE scans (
            id TEXT PRIMARY KEY,
            started_at TEXT NOT NULL,
            finished_at TEXT,
            target TEXT NOT NULL,
            target_type TEXT NOT NULL,
            status TEXT NOT NULL,
            rule_pack TEXT,
            config_hash TEXT,
            engine_version TEXT,
            rules_version TEXT,
            total_files INTEGER DEFAULT 0,
            total_matches INTEGER DEFAULT 0,
            error_message TEXT,
            created_at TEXT DEFAULT (datetime('now'))
        );
        CREATE TABLE file_scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id TEXT NOT NULL,
            path TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            engine_version TEXT NOT NULL,
            rules_version TEXT NOT NULL,
            reused_from_scan TEXT,
            findings_count INTEGER DEFAULT 0,
            created_at TEXT DEFAULT (datetime('now')),
            UNIQUE(scan_id, path)
        );
        INSERT INTO scans (id, started_at, target, target_type, status)
            VALUES ('s1', '2026-01-01T00:00:00+00:00', '/t', 'files', 'completed');
        INSERT INTO file_scans
            (scan_id, path, sha256, engine_version, rules_version, findings_count)
            VALUES ('s1', '/tmp/a', 'h', 'eng', 'rules', 3);
        PRAGMA user_version = 2;
        """
    )
    conn.commit()
    conn.close()

    db = SQLiteOutputDB(path)
    try:
        assert db.user_version == 5
        rows = db.get_file_scans_by_scan("s1")
        assert len(rows) == 1
        assert rows[0]["module"] == "files"
        assert rows[0]["findings_count"] == 3
        # The rebuilt table accepts another module for the same path.
        db.create_scan("s2", "/t", "files")
        db.record_file_scan(
            "s2", "/tmp/a", "h2", "eng", "rules", module="logs"
        )
        assert db.get_file_scan("s2", "logs", "/tmp/a") is not None
    finally:
        db.close()


def test_migration_from_v3_adds_app_version_and_records_latest(tmp_path):
    import sqlite3

    from vindex.branding import __version__

    path = tmp_path / "v3.sqlite"
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE scans (
            id TEXT PRIMARY KEY,
            started_at TEXT NOT NULL,
            finished_at TEXT,
            target TEXT NOT NULL,
            target_type TEXT NOT NULL,
            status TEXT NOT NULL,
            rule_pack TEXT,
            config_hash TEXT,
            engine_version TEXT,
            rules_version TEXT,
            total_files INTEGER DEFAULT 0,
            total_matches INTEGER DEFAULT 0,
            error_message TEXT,
            created_at TEXT DEFAULT (datetime('now'))
        );
        CREATE TABLE file_scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id TEXT NOT NULL,
            module TEXT NOT NULL DEFAULT 'files',
            path TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            engine_version TEXT NOT NULL,
            rules_version TEXT NOT NULL,
            reused_from_scan TEXT,
            findings_count INTEGER DEFAULT 0,
            rows_scanned INTEGER DEFAULT 0,
            matches_blob BLOB,
            created_at TEXT DEFAULT (datetime('now')),
            UNIQUE(scan_id, module, path)
        );
        INSERT INTO scans (id, started_at, target, target_type, status)
            VALUES ('s1', '2026-01-01T00:00:00+00:00', '/t', 'files', 'completed');
        INSERT INTO file_scans
            (scan_id, module, path, sha256, engine_version, rules_version)
            VALUES ('s1', 'files', '/tmp/a', 'h', 'eng', 'rules');
        PRAGMA user_version = 3;
        """
    )
    conn.commit()
    conn.close()

    db = SQLiteOutputDB(path)
    try:
        assert db.schema_version == 5
        assert db.get_file_scan("s1", "files", "/tmp/a") is not None
        migrations = db.list_schema_migrations()
        assert [row["version"] for row in migrations] == [1, 2, 3, 4, 5]
        assert migrations[4]["app_version"] == __version__
        assert db.create_scan("s2", "/t", "files", app_version=__version__) is None
        assert db.get_scan("s2")["app_version"] == __version__
    finally:
        db.close()


def test_schema_version_newer_than_supported_is_rejected(tmp_path):
    import sqlite3

    import pytest

    from vindex.exceptions import SchemaVersionError
    from vindex.output.sqlite_db import USER_VERSION

    path = tmp_path / "future.sqlite"
    conn = sqlite3.connect(path)
    conn.execute(f"PRAGMA user_version = {USER_VERSION + 1}")
    conn.commit()
    conn.close()

    with pytest.raises(SchemaVersionError, match="newer than supported"):
        SQLiteOutputDB(path)

    conn = sqlite3.connect(path)
    try:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == USER_VERSION + 1
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'"
            ).fetchone()[0]
            == 0
        )
    finally:
        conn.close()


def test_ensure_schema_repairs_pragma_from_admin_version(tmp_path):
    import sqlite3

    path = tmp_path / "out.sqlite"
    db = SQLiteOutputDB(path)
    try:
        assert db.ensure_schema() == 5
        assert db.schema_upgraded_from is None
    finally:
        db.close()

    conn = sqlite3.connect(path)
    conn.execute("PRAGMA user_version = 0")
    conn.commit()
    conn.close()

    db = SQLiteOutputDB(path)
    try:
        assert db.schema_version == 5
        assert db.schema_upgraded_from is None
        assert [row["version"] for row in db.list_schema_migrations()] == [1, 2, 3, 4, 5]
    finally:
        db.close()


def test_file_scan_cache_is_per_module_with_payload(tmp_path):
    db = _make_db(tmp_path)
    try:
        db.create_scan("s1", "/t", "files")
        db.record_file_scan(
            "s1",
            "/tmp/a.log",
            "h",
            "eng",
            "rules",
            module="logs",
            rows_scanned=12,
            matches_blob=b"payload",
            findings_count=2,
        )
        db.finalize_scan("s1", status="completed")
        assert (
            db.lookup_file_scan("/tmp/a.log", "h", "eng", "rules", module="logs")
            is not None
        )
        assert db.lookup_file_scan("/tmp/a.log", "h", "eng", "rules", module="files") is None
        assert db.get_file_scan_matches("s1", "logs", "/tmp/a.log") == b"payload"
        hit = db.lookup_file_scan("/tmp/a.log", "h", "eng", "rules", module="logs")
        assert hit is not None
        assert hit["module"] == "logs"
        assert hit["rows_scanned"] == 12
    finally:
        db.close()


def test_scanner_defaults_to_unified_sqlite_output(tmp_path, monkeypatch):
    import asyncio

    from vindex.checkpoint import store as checkpoint_store
    from vindex.config import VindexSettings
    from vindex.core.scanner import Scanner

    target = tmp_path / "target"
    target.mkdir()
    (target / "sample.txt").write_text("hello", encoding="utf-8")
    db_path = tmp_path / "auto_output.sqlite"
    monkeypatch.setattr(checkpoint_store, "DEFAULT_DB_PATH", str(db_path))
    settings = VindexSettings.model_validate(
        {
            "scan": {"modules": ["files"], "max_workers": 1},
            "files": {"paths": [str(target)]},
            "rules": {
                "yara_dirs": [],
                "sigma_dirs": [],
                "dsl_dirs": [],
                "python_dirs": [],
                "cache_dir": str(tmp_path / "cache"),
            },
            "iocs": {"dirs": []},
            "output": {"output_dir": str(tmp_path / "results"), "handlers": []},
        }
    )
    asyncio.run(Scanner(settings, use_cache=False).scan())

    db = SQLiteOutputDB(db_path)
    try:
        from vindex.branding import __version__
        from vindex.core.engine_version import compute_engine_version

        scans = db.list_scans()
        assert len(scans) == 1
        assert scans[0]["status"] == "completed"
        assert scans[0]["target_type"] == "files"
        assert scans[0]["engine_version"] == compute_engine_version()
        assert scans[0]["engine_version"] != __version__
        assert scans[0]["rules_version"]
        assert scans[0]["app_version"] == __version__
        rows = db.get_file_scans_by_scan(scans[0]["id"], module="files")
        assert [row["path"] for row in rows] == [str(target / "sample.txt")]
        html_files = list((tmp_path / "results").glob("scan_*.html"))
        assert len(html_files) == 1
        assert scans[0]["id"] in html_files[0].read_text(encoding="utf-8")
    finally:
        db.close()
