"""Shared SQLite connection helper configured for durability and secure erasure."""

from __future__ import annotations

import sqlite3
import threading
from pathlib import Path


class ShieldDatabase:
    """Thread-safe SQLite wrapper with WAL mode and `secure_delete=ON`.

    Note: `PRAGMA secure_delete = ON` ensures SQLite overwrites deleted rows
    and freed pages with zeros immediately rather than leaving plaintext debris
    in free-list pages.
    """

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.is_memory = str(db_path) == ":memory:"
        if not self.is_memory:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.db_path),
            check_same_thread=False,
            isolation_level=None,  # explicit transactions
        )
        self._conn.row_factory = sqlite3.Row
        self._configure()

    def _configure(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA secure_delete = ON;")
            if not self.is_memory:
                cur.execute("PRAGMA journal_mode = WAL;")
                cur.execute("PRAGMA synchronous = NORMAL;")
            cur.execute("PRAGMA foreign_keys = ON;")
            cur.execute("PRAGMA busy_timeout = 5000;")

    @property
    def lock(self) -> threading.RLock:
        return self._lock

    @property
    def conn(self) -> sqlite3.Connection:
        return self._conn

    def execute_script(self, sql: str) -> None:
        with self._lock:
            self._conn.executescript(sql)

    def close(self) -> None:
        with self._lock:
            self._conn.close()
