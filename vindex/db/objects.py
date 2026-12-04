"""Database-object scanning: triggers, events, routines, views and UDFs.

Row-level rules only see table data. In MySQL/MariaDB a large part of a
compromise lives in schema objects instead:

* triggers that run on every INSERT/UPDATE and call ``sys_exec`` or write files
* scheduled events (a cron inside the database)
* stored procedures/functions with ``INTO OUTFILE`` or dynamic SQL
* user-defined functions loaded from a shared library (``lib_mysqludf_sys``)
* views whose definition embeds injected ``UNION SELECT``

The same idea applies to PostgreSQL (``pg_trigger``, ``pg_event_trigger``,
``pg_proc``, ``pg_views``) and SQLite (``sqlite_master``), so the scanner is
dialect-aware and falls back to best effort when a catalog is not readable.
"""

from __future__ import annotations

import re
from typing import Any

from vindex.log import log
from vindex.models import RuleMatch

# SQL-object bodies are code, so the checks are narrower and more decisive than
# the generic row patterns: these constructs have no reason to appear in a
# trigger or a view on a normal CMS database.
_CODE_PATTERNS: list[tuple[str, str, str]] = [
    (
        "object_exec_udf",
        "CRITICAL",
        r"\b(?:sys_exec|sys_eval|sys_get|lib_mysqludf_sys|do_system)\b",
    ),
    (
        "object_file_write",
        "CRITICAL",
        r"\b(?:into\s+(?:out|dump)file|load_file\s*\(|pg_read_file|pg_write_file|copy\s+.*\bto\s+program)\b",
    ),
    (
        "object_shell",
        "CRITICAL",
        r"\b(?:xp_cmdshell|sp_oacreate|sp_oamethod|wscript\.shell|shell\.application)\b",
    ),
    (
        "object_dynamic_sql",
        "HIGH",
        r"\b(?:prepare|execute\s+immediate|exec\s*\(|sp_executesql)\b",
    ),
    (
        "object_injection",
        "HIGH",
        r"\b(?:union\s+(?:all\s+)?select|information_schema\.(?:tables|columns|schemata))\b",
    ),
    (
        "object_encoded",
        "HIGH",
        r"\b(?:base64_decode|from_base64|decode\s*\(\s*['\"]base64|chr\s*\(\s*\d+\s*\)\s*\|\|)",
    ),
    (
        "object_privilege_change",
        "HIGH",
        r"\b(?:create\s+user|alter\s+user|grant\s+all|set\s+password|identified\s+by)\b",
    ),
    (
        "object_replication",
        "MEDIUM",
        r"\b(?:change\s+master\s+to|start\s+slave|set\s+global\s+general_log)\b",
    ),
]

_COMPILED = [
    (kind, severity, re.compile(pattern, re.IGNORECASE))
    for kind, severity, pattern in _CODE_PATTERNS
]

_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
_SNIPPET = 200


async def _fetch(
    database: Any,
    conn: Any,
    sql: str,
    params: list[Any] | None = None,
) -> list[dict[str, Any]]:
    """Run a catalog query on any supported backend.

    ``fetch_all`` is only implemented by the MySQL driver, so the other
    dialects read their driver cursor directly. Errors are returned as an empty
    list: a catalog that the account cannot read is not a scan failure.
    """

    dialect = getattr(database, "dialect", "")
    try:
        if dialect == "mysql":
            mysql_conn = conn._conn  # type: ignore[attr-defined]
            normalized = sql.replace("?", "%s")
            async with mysql_conn.cursor() as cursor:
                await cursor.execute(normalized, params or [])
                names = [description[0] for description in cursor.description or []]
                rows = await cursor.fetchall()
            result = [dict(zip(names, row, strict=False)) for row in rows]
            log(f"DB objects query: {normalized} params={params or []} -> {len(result)} rows")
            return result
        if dialect == "postgresql":
            rows = await conn._conn.fetch(sql, *(params or []))  # type: ignore[attr-defined]
            return [dict(row) for row in rows]
        if dialect == "sqlite":
            cursor = await conn._conn.execute(sql, params or [])  # type: ignore[attr-defined]
            rows = await cursor.fetchall()
            return [dict(row) for row in rows]
    except Exception as exc:  # noqa: BLE001 - catalog access is best effort
        log(
            f"DB objects query failed: {sql} params={params or []} "
            f"error={type(exc).__name__}: {exc}"
        )
        return []
    return []


async def collect_objects(
    database: Any, conn: Any, schema: str | None
) -> list[dict[str, Any]]:
    """Return schema objects as ``{kind, name, target, definer, body}``."""

    dialect = getattr(database, "dialect", "")
    objects: list[dict[str, Any]] = []

    if dialect == "mysql":
        scope = schema or ""
        if not scope:
            # Discovery passes schema=None for the current database.
            rows = await _fetch(database, conn, "SELECT DATABASE() AS db")
            scope = str(rows[0].get("db") or "") if rows else ""
        log(f"DB objects scan: schema='{scope}', dialect=mysql")
        queries = [
            (
                "trigger",
                """SELECT TRIGGER_NAME AS name, EVENT_OBJECT_TABLE AS target,
                          DEFINER AS definer, ACTION_TIMING AS timing,
                          EVENT_MANIPULATION AS event, ACTION_STATEMENT AS body
                   FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = ?""",
            ),
            (
                "event",
                """SELECT EVENT_NAME AS name, EVENT_TYPE AS target,
                          DEFINER AS definer, STATUS AS timing,
                          INTERVAL_VALUE AS event, EVENT_DEFINITION AS body
                   FROM information_schema.EVENTS WHERE EVENT_SCHEMA = ?""",
            ),
            (
                "routine",
                """SELECT ROUTINE_NAME AS name, ROUTINE_TYPE AS target,
                          DEFINER AS definer, SECURITY_TYPE AS timing,
                          DTD_IDENTIFIER AS event, ROUTINE_DEFINITION AS body
                   FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA = ?""",
            ),
            (
                "view",
                """SELECT TABLE_NAME AS name, 'view' AS target,
                          DEFINER AS definer, SECURITY_TYPE AS timing,
                          CHECK_OPTION AS event, VIEW_DEFINITION AS body
                   FROM information_schema.VIEWS WHERE TABLE_SCHEMA = ?""",
            ),
        ]
        for kind, sql in queries:
            for row in await _fetch(database, conn, sql, [scope]):
                row["kind"] = kind
                objects.append(row)
        # UDFs live in the mysql schema and are readable only with privileges.
        for row in await _fetch(
            database, conn, "SELECT name, dl AS target, type AS body FROM mysql.func"
        ):
            row["kind"] = "udf"
            objects.append(row)
        udf_count = len([o for o in objects if o.get("kind") == "udf"])
        log(f"DB objects: mysql.func -> {udf_count} UDF(s)")
        for row in await _fetch(
            database,
            conn,
            "SELECT name, dl AS target, dl AS body FROM mysql.plugin WHERE dl IS NOT NULL",
        ):
            row["kind"] = "plugin"
            objects.append(row)
        plugin_count = len([o for o in objects if o.get("kind") == "plugin"])
        log(f"DB objects: mysql.plugin -> {plugin_count} plugin(s)")

    elif dialect == "postgresql":
        queries = [
            (
                "trigger",
                """SELECT t.tgname AS name, c.relname AS target, NULL AS definer,
                          tgtype::text AS timing, pg_get_triggerdef(t.oid) AS body
                   FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
                   WHERE NOT t.tgisinternal""",
            ),
            (
                "event_trigger",
                """SELECT evtname AS name, evtevent AS target, NULL AS definer,
                          evtenabled::text AS timing, evtdefinition AS body
                   FROM pg_event_trigger""",
            ),
            (
                "routine",
                """SELECT p.proname AS name, n.nspname AS target,
                          pg_get_userbyid(p.proowner) AS definer,
                          CASE p.prosecdef WHEN true THEN 'DEFINER' ELSE 'INVOKER' END AS timing,
                          pg_get_functiondef(p.oid) AS body
                   FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
                   WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')""",
            ),
            (
                "view",
                """SELECT c.relname AS name, n.nspname AS target,
                          pg_get_userbyid(c.relowner) AS definer,
                          'view' AS timing, pg_get_viewdef(c.oid) AS body
                   FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                   WHERE c.relkind IN ('v', 'm')
                     AND n.nspname NOT IN ('pg_catalog', 'information_schema')""",
            ),
        ]
        for kind, sql in queries:
            for row in await _fetch(database, conn, sql):
                row["kind"] = kind
                objects.append(row)

    elif dialect == "sqlite":
        rows = await _fetch(
            database,
            conn,
            "SELECT name, tbl_name AS target, NULL AS definer, type AS timing, sql AS body "
            "FROM sqlite_master WHERE type IN ('trigger', 'view') AND sql IS NOT NULL",
        )
        for row in rows:
            row["kind"] = "trigger" if "TRIGGER" in str(row.get("timing", "")).upper() else "view"
            objects.append(row)

    return objects


def _snippet(body: str, start: int, end: int) -> str:
    lo = max(0, start - 40)
    hi = min(len(body), end + 40)
    return body[lo:hi].replace("\r", " ").replace("\n", " ")[:_SNIPPET]


def _object_match(database: Any, schema: str | None, obj: dict[str, Any]) -> RuleMatch | None:
    kind = str(obj.get("kind") or "object")
    name = str(obj.get("name") or "")
    target = str(obj.get("target") or "")
    definer = str(obj.get("definer") or "")
    body = str(obj.get("body") or "")
    findings: list[dict[str, str]] = []

    if kind in ("udf", "plugin"):
        findings.append(
            {
                "kind": "unexpected_native_extension",
                "severity": "HIGH",
                "snippet": f"{name} -> {target}",
            }
        )

    for pattern_kind, severity, regex in _COMPILED:
        match = regex.search(body)
        if match:
            findings.append(
                {
                    "kind": pattern_kind,
                    "severity": severity,
                    "snippet": _snippet(body, match.start(), match.end()),
                }
            )

    if not findings:
        return None

    severity = max((item["severity"] for item in findings), key=lambda value: _RANK[value])
    dialect = getattr(database, "dialect", "sql")
    return RuleMatch(
        rule_id=f"db_object:{dialect}:{kind}",
        rule_type="DB_OBJECT",
        rule_name=f"Suspicious database {kind}: {name or target}",
        severity=severity,
        tags=["attack.persistence", "db-object", f"db-object:{kind}"],
        meta={
            "schema": schema,
            "object_kind": kind,
            "object_name": name,
            "target": target,
            "definer": definer,
            "timing": obj.get("timing"),
            "event": obj.get("event"),
        },
        matched_data={
            "object": name,
            "target": target,
            "definer": definer,
            "findings": findings,
        },
        row_pk=name,
        table=f"db_object:{kind}",
    )


async def scan_db_objects(
    database: Any,
    conn: Any,
    schema: str | None,
) -> list[RuleMatch]:
    """Scan every schema object and return matches for the suspicious ones."""

    if database is None or conn is None:
        return []
    objects = await collect_objects(database, conn, schema)
    matches: list[RuleMatch] = []
    for obj in objects:
        match = _object_match(database, schema, obj)
        if match is not None:
            matches.append(match)
    if objects:
        log(f"DB objects: {len(objects)} checked, {len(matches)} suspicious")
    else:
        log(
            "DB objects: 0 checked (no triggers, events, routines, views, or UDFs "
            f"found in schema '{schema or 'current'}')"
        )
    return matches
