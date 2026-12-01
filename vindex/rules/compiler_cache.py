"""Disk cache for compiled rules with mtime-based invalidation."""

from __future__ import annotations

import hashlib
import json
import pickle
from pathlib import Path
from typing import Any


class RuleCache:
    """Persists compiled rules to disk, invalidated by source mtime + config hash."""

    def __init__(self, cache_dir: str = "~/.cache/vindex/rules") -> None:
        self.cache_dir = Path(cache_dir).expanduser()
        self.cache_dir.mkdir(parents=True, exist_ok=True)

    def _cache_key(self, source_path: str, config_hash: str) -> str:
        digest = hashlib.sha256(f"{source_path}:{config_hash}".encode()).hexdigest()
        return f"{digest}.pkl"

    def _meta_path(self, cache_path: Path) -> Path:
        return cache_path.with_suffix(".meta.json")

    def get(self, source_path: str, config_hash: str) -> Any | None:
        """Return cached compiled rule if source mtime/config unchanged."""

        cache_path = self.cache_dir / self._cache_key(source_path, config_hash)
        meta_path = self._meta_path(cache_path)
        if not cache_path.exists() or not meta_path.exists():
            return None
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        try:
            current_mtime = str(Path(source_path).stat().st_mtime)
        except OSError:
            return None
        if meta.get("mtime") != current_mtime:
            return None
        try:
            return pickle.loads(cache_path.read_bytes())
        except (OSError, pickle.PickleError):
            return None

    def set(self, source_path: str, config_hash: str, compiled: Any) -> None:
        """Store a compiled rule with its source mtime."""

        cache_path = self.cache_dir / self._cache_key(source_path, config_hash)
        meta_path = self._meta_path(cache_path)
        try:
            mtime = str(Path(source_path).stat().st_mtime)
        except OSError:
            mtime = "0"
        try:
            cache_path.write_bytes(pickle.dumps(compiled))
            meta_path.write_text(
                json.dumps({"source": source_path, "mtime": mtime}, indent=2),
                encoding="utf-8",
            )
        except Exception:
            # Caching is best-effort: unpicklable rules are simply not cached.
            for path in (cache_path, meta_path):
                try:
                    path.unlink(missing_ok=True)
                except OSError:
                    pass

    def invalidate(self, source_path: str, config_hash: str) -> None:
        """Remove a cached rule."""

        cache_path = self.cache_dir / self._cache_key(source_path, config_hash)
        meta_path = self._meta_path(cache_path)
        for p in (cache_path, meta_path):
            try:
                p.unlink(missing_ok=True)  # type: ignore[attr-defined]
            except OSError:
                pass

    def config_hash(self, config: Any) -> str:
        """Stable hash of rule-relevant configuration."""

        payload = json.dumps(config, sort_keys=True, default=str).encode()
        return hashlib.sha256(payload).hexdigest()
