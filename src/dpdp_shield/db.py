"""Shared SQLite connection helper configured for durability and secure erasure."""

from __future__ import annotations

import hashlib
import hmac
import sqlite3
import threading
from pathlib import Path


class KeyMismatchError(RuntimeError):
    """Raised when the configured master key does not match an existing database."""


class ShieldDatabase:
    """Thread-safe SQLite wrapper with WAL mode, `secure_delete=ON`, and key-fingerprint check.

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
        self.execute_script(
            """
            CREATE TABLE IF NOT EXISTS shield_meta (
                key   TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            """
        )

    def _configure(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA secure_delete = ON;")
            if not self.is_memory:
                cur.execute("PRAGMA journal_mode = WAL;")
                cur.execute("PRAGMA synchronous = NORMAL;")
            cur.execute("PRAGMA foreign_keys = ON;")
            cur.execute("PRAGMA busy_timeout = 5000;")

    def verify_or_bind_master_key(self, master_key: bytes) -> None:
        """Bind `master_key` fingerprint on a new DB, or fail loudly on mismatch."""
        fp = hmac.new(master_key, b"dpdp-shield-key-check-v1", hashlib.sha256).hexdigest()
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM shield_meta WHERE key = 'master_key_fingerprint'"
            ).fetchone()
            if row is None:
                # Refuse to bind a brand-new key to a populated legacy DB created without a fingerprint.
                has_data = False
                for tbl in ("user_keys", "vault_tokens", "consents", "audit_salts"):
                    exists = self._conn.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (tbl,)
                    ).fetchone()
                    if exists:
                        cnt = self._conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]
                        if cnt > 0:
                            has_data = True
                            break
                if has_data:
                    raise KeyMismatchError(
                        "Existing database contains records without a master key fingerprint; "
                        "refusing to proceed blindly. Verify DPDP_MASTER_KEY before accessing or erasing data."
                    )
                self._conn.execute(
                    "INSERT INTO shield_meta (key, value) VALUES ('master_key_fingerprint', ?)",
                    (fp,),
                )
            elif not hmac.compare_digest(row["value"], fp):
                raise KeyMismatchError(
                    "DPDP_MASTER_KEY does not match the fingerprint recorded in this database. "
                    "Aborting to prevent silent data access failure or no-op erasure."
                )

    def assert_master_key_matches(self, master_key: bytes) -> None:
        """Verify `master_key` matches the recorded DB fingerprint (raises on mismatch)."""
        fp = hmac.new(master_key, b"dpdp-shield-key-check-v1", hashlib.sha256).hexdigest()
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM shield_meta WHERE key = 'master_key_fingerprint'"
            ).fetchone()
            if row is None or not hmac.compare_digest(row["value"], fp):
                raise KeyMismatchError(
                    "DPDP_MASTER_KEY verification failed against database fingerprint."
                )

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
