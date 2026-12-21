"""Per-scan SQLite mapping store for reversible pseudonymization.

Mappings live in the ``pseudo_mappings`` table of the unified output database
by default, partitioned by ``scan_id``; no extra per-scan file is created.
The legacy file-backed constructor (``{scan_id}_pseudo.db``) is still supported
for reading old mapping databases.

All methods writing mappings are scoped to ``scan_id``. The mapping itself is
the sensitive reversal key: it is the only place the original values are
recoverable from, so the unified DB must be protected like the clear report.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from vindex.pseudo.registry import PseudonymizerFunc

__all__ = ["MappingStore"]

_COMMIT_EVERY = 1000


def _schema_sql(table: str, index: str) -> str:
    return f"""
CREATE TABLE IF NOT EXISTS {table} (
    scan_id  TEXT NOT NULL,
    category TEXT NOT NULL,
    original TEXT NOT NULL,
    pseudo   TEXT NOT NULL,
    count    INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (scan_id, category, original)
);
CREATE INDEX IF NOT EXISTS {index} ON {table} (scan_id, pseudo);
"""


class MappingStore:
    """SQLite-backed, scan-scoped original <-> pseudonym mapping."""

    def __init__(
        self,
        scan_id: str,
        mapping_dir: Path | str | None = None,
        *,
        db_path: Path | str | None = None,
    ) -> None:
        self.scan_id = scan_id
        if db_path is not None:
            self.db_path = Path(db_path).expanduser()
            self.mapping_dir = self.db_path.parent
            self._table = "pseudo_mappings"
            self._index = "idx_pseudo_lookup"
            # The unified DB is shared with the output handler: keep write
            # transactions short so the two connections never block each other.
            self._commit_every = 1
        else:
            if mapping_dir is None:
                raise ValueError("MappingStore requires mapping_dir or db_path")
            self.mapping_dir = Path(mapping_dir).expanduser()
            self.mapping_dir.mkdir(parents=True, exist_ok=True)
            self.db_path = self.mapping_dir / f"{scan_id}_pseudo.db"
            self._table = "mappings"
            self._index = "idx_pseudo"
            self._commit_every = _COMMIT_EVERY
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path))
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA busy_timeout=5000;")
        self._conn.executescript(_schema_sql(self._table, self._index))
        self._conn.commit()
        # Per-category sequence counters, seeded from any rows already present
        # (relevant only if a scan id is reused) so tokens never collide.
        self._counters: dict[str, int] = {}
        for category, current in self._conn.execute(
            f"SELECT category, COUNT(*) FROM {self._table} "
            "WHERE scan_id = ? GROUP BY category",
            (scan_id,),
        ):
            self._counters[str(category)] = int(current)
        self._pending = 0

    def get_or_create(self, category: str, original: str, generator_fn: PseudonymizerFunc) -> str:
        """Return the existing pseudonym for ``original`` or create and store one.

        Deterministic within a scan: the same ``(category, original)`` always
        maps to the same token, and the counter advances only for new values.
        """

        row = self._conn.execute(
            f"SELECT pseudo FROM {self._table} "
            "WHERE scan_id = ? AND category = ? AND original = ?",
            (self.scan_id, category, original),
        ).fetchone()
        if row is not None:
            self._conn.execute(
                f"UPDATE {self._table} SET count = count + 1 "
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
            f"INSERT INTO {self._table} (scan_id, category, original, pseudo, count) "
            "VALUES (?, ?, ?, ?, 1)",
            (self.scan_id, category, original, pseudo),
        )
        self._pending += 1
        self._maybe_commit()
        return pseudo

    def get_original(self, category: str, pseudo: str) -> str | None:
        """Reverse lookup within a category (exact match)."""

        row = self._conn.execute(
            f"SELECT original FROM {self._table} "
            "WHERE scan_id = ? AND category = ? AND pseudo = ?",
            (self.scan_id, category, pseudo),
        ).fetchone()
        return str(row[0]) if row is not None else None

    def find_original(self, pseudo: str) -> str | None:
        """Reverse lookup across all categories (exact match on the token)."""

        row = self._conn.execute(
            f"SELECT original FROM {self._table} "
            "WHERE scan_id = ? AND pseudo = ? LIMIT 1",
            (self.scan_id, pseudo),
        ).fetchone()
        return str(row[0]) if row is not None else None

    def pairs(self) -> list[tuple[str, str]]:
        """Return every ``(pseudo, original)`` pair, longest token first.

        Used by ``vindex ai decode`` to restore originals in an LLM response.
        """

        rows = self._conn.execute(
            f"SELECT pseudo, original FROM {self._table} WHERE scan_id = ?",
            (self.scan_id,),
        ).fetchall()
        pairs = [(str(pseudo), str(original)) for pseudo, original in rows]
        pairs.sort(key=lambda pair: -len(pair[0]))
        return pairs

    def export_all(self) -> dict[str, dict[str, str]]:
        """Full mapping grouped by category: ``{category: {original: pseudo}}``."""

        grouped: dict[str, dict[str, str]] = {}
        for category, original, pseudo in self._conn.execute(
            f"SELECT category, original, pseudo FROM {self._table} "
            "WHERE scan_id = ? ORDER BY category, original",
            (self.scan_id,),
        ):
            grouped.setdefault(str(category), {})[str(original)] = str(pseudo)
        return grouped

    def _maybe_commit(self) -> None:
        if self._pending >= self._commit_every:
            self._conn.commit()
            self._pending = 0

    def close(self) -> None:
        """Flush pending writes and close the database."""

        try:
            self._conn.commit()
        finally:
            self._conn.close()

    @classmethod
    def from_output(cls, db_path: Path | str, scan_id: str) -> MappingStore:
        """Open mappings stored in the unified output database for ``scan_id``."""

        return cls(scan_id, db_path=db_path)

    @classmethod
    def from_path(cls, path: Path | str) -> MappingStore:
        """Open an existing legacy mapping database for decoding.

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
        store._table = "mappings"
        store._index = "idx_pseudo"
        store._commit_every = _COMMIT_EVERY
        store._conn = sqlite3.connect(str(db_path))
        store._conn.execute("PRAGMA busy_timeout=5000;")
        store._counters = {}
        store._pending = 0
        return store

    def __enter__(self) -> MappingStore:
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()
