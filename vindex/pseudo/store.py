"""Per-scan SQLite mapping store for reversible pseudonymization.

One database is created per scan (``{scan_id}_pseudo.db``) and holds the
original -> pseudonym mapping for every unique value that was replaced. This
file is the sensitive reversal key: it is the only place the original values
are recoverable from, so it must be protected like the clear report.

Writes happen from the scanner's single async event loop, so the connection is
used sequentially; WAL mode and a busy timeout are set defensively in case a
``vindex ai-decode`` process opens the same file concurrently (read-only use).
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from vindex.pseudo.registry import PseudonymizerFunc

__all__ = ["MappingStore"]

_SCHEMA = """
CREATE TABLE IF NOT EXISTS mappings (
    scan_id  TEXT NOT NULL,
    category TEXT NOT NULL,
    original TEXT NOT NULL,
    pseudo   TEXT NOT NULL,
    count    INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (scan_id, category, original)
);
"""

_INDEX = "CREATE INDEX IF NOT EXISTS idx_pseudo ON mappings (scan_id, pseudo);"

# Commit interval for the append-heavy scan path: the WAL would otherwise grow
# unbounded between checkpoints, and a crash would lose the whole mapping.
_COMMIT_EVERY = 1000


class MappingStore:
    """SQLite-backed, scan-scoped original <-> pseudonym mapping."""

    def __init__(self, scan_id: str, mapping_dir: Path | str) -> None:
        self.scan_id = scan_id
        self.mapping_dir = Path(mapping_dir).expanduser()
        self.mapping_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.mapping_dir / f"{scan_id}_pseudo.db"
        self._conn = sqlite3.connect(str(self.db_path))
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA busy_timeout=5000;")
        self._conn.execute(_SCHEMA)
        self._conn.execute(_INDEX)
        self._conn.commit()
        # Per-category sequence counters, seeded from any rows already present
        # (relevant only if a scan id is reused) so tokens never collide.
        self._counters: dict[str, int] = {}
        for (category,) in self._conn.execute(
            "SELECT category FROM mappings WHERE scan_id = ?", (scan_id,)
        ):
            self._counters.setdefault(category, 0)
        for category, current in self._conn.execute(
            "SELECT category, COUNT(*) FROM mappings WHERE scan_id = ? GROUP BY category",
            (scan_id,),
        ):
            self._counters[category] = max(self._counters.get(category, 0), current)
        self._pending = 0

    def get_or_create(self, category: str, original: str, generator_fn: PseudonymizerFunc) -> str:
        """Return the existing pseudonym for ``original`` or create and store one.

        Deterministic within a scan: the same ``(category, original)`` always
        maps to the same token, and the counter advances only for new values.
        """

        row = self._conn.execute(
            "SELECT pseudo FROM mappings WHERE scan_id = ? AND category = ? AND original = ?",
            (self.scan_id, category, original),
        ).fetchone()
        if row is not None:
            self._conn.execute(
                "UPDATE mappings SET count = count + 1 "
                "WHERE scan_id = ? AND category = ? AND original = ?",
                (self.scan_id, category, original),
            )
            self._pending += 1
            self._maybe_commit()
            return str(row[0])

        counter = self._counters.get(category, 0) + 1
        self._counters[category] = counter
        pseudo = generator_fn(original, counter)
        self._conn.execute(
            "INSERT INTO mappings (scan_id, category, original, pseudo, count) "
            "VALUES (?, ?, ?, ?, 1)",
            (self.scan_id, category, original, pseudo),
        )
        self._pending += 1
        self._maybe_commit()
        return pseudo

    def get_original(self, category: str, pseudo: str) -> str | None:
        """Reverse lookup within a category (exact match)."""

        row = self._conn.execute(
            "SELECT original FROM mappings "
            "WHERE scan_id = ? AND category = ? AND pseudo = ?",
            (self.scan_id, category, pseudo),
        ).fetchone()
        return str(row[0]) if row is not None else None

    def find_original(self, pseudo: str) -> str | None:
        """Reverse lookup across all categories (exact match on the token)."""

        row = self._conn.execute(
            "SELECT original FROM mappings WHERE pseudo = ? LIMIT 1", (pseudo,)
        ).fetchone()
        return str(row[0]) if row is not None else None

    def pairs(self) -> list[tuple[str, str]]:
        """Return every ``(pseudo, original)`` pair, longest token first.

        Used by ``vindex ai-decode`` to restore originals in an LLM response.
        """

        rows = self._conn.execute("SELECT pseudo, original FROM mappings").fetchall()
        return [(str(pseudo), str(original)) for pseudo, original in rows]

    def export_all(self) -> dict[str, dict[str, str]]:
        """Full mapping grouped by category: ``{category: {original: pseudo}}``."""

        grouped: dict[str, dict[str, str]] = {}
        for category, original, pseudo in self._conn.execute(
            "SELECT category, original, pseudo FROM mappings ORDER BY category, original"
        ):
            grouped.setdefault(str(category), {})[str(original)] = str(pseudo)
        return grouped

    def _maybe_commit(self) -> None:
        if self._pending >= _COMMIT_EVERY:
            self._conn.commit()
            self._pending = 0

    def close(self) -> None:
        """Flush pending writes and close the database."""

        try:
            self._conn.commit()
        finally:
            self._conn.close()

    @classmethod
    def from_path(cls, path: Path | str) -> MappingStore:
        """Open an existing mapping database for decoding (read/write).

        The scan id is taken from the file name (``{scan_id}_pseudo.db``) when
        present so category-scoped lookups keep working; decoding mostly relies
        on :meth:`pairs`, which is scan-agnostic.
        """

        db_path = Path(path).expanduser()
        suffix = "_pseudo.db"
        scan_id = db_path.name[: -len(suffix)] if db_path.name.endswith(suffix) else db_path.stem
        store = cls.__new__(cls)
        store.scan_id = scan_id
        store.mapping_dir = db_path.parent
        store.db_path = db_path
        store._conn = sqlite3.connect(str(db_path))
        store._conn.execute("PRAGMA busy_timeout=5000;")
        store._counters = {}
        store._pending = 0
        return store

    def __enter__(self) -> MappingStore:
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()