"""One-call Data Principal erasure coordinator with key verification, outbox retries, and signed receipts."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import time
import uuid
from typing import Any, Callable

from .consent import AuditLogger, ConsentRegistry
from .db import ShieldDatabase
from .vault import TokenVault

ErasureHook = Callable[[str], dict[str, Any] | bool | None]

_ERASURE_SCHEMA = """
CREATE TABLE IF NOT EXISTS erasure_receipts (
    erasure_id     TEXT PRIMARY KEY,
    timestamp      REAL NOT NULL,
    reason         TEXT NOT NULL,
    complete       INTEGER NOT NULL,
    summary_json   TEXT NOT NULL,
    signature_hmac TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS erasure_outbox (
    outbox_id      TEXT PRIMARY KEY,
    erasure_id     TEXT NOT NULL,
    hook_name      TEXT NOT NULL,
    target_enc     BLOB,
    nonce          BLOB,
    tag            BLOB,
    algorithm      TEXT NOT NULL,
    attempts       INTEGER NOT NULL DEFAULT 0,
    last_error     TEXT,
    status         TEXT NOT NULL,
    created_at     REAL NOT NULL,
    updated_at     REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_erasure_outbox_status
    ON erasure_outbox (status);
"""


def _vacuum_off_lock(db: ShieldDatabase) -> bool:
    """Run VACUUM on a separate SQLite connection so live requests aren't stalled on `db.lock`."""
    if db.is_memory:
        return False
    conn = sqlite3.connect(str(db.db_path), timeout=5.0, isolation_level=None)
    try:
        conn.execute("PRAGMA busy_timeout = 5000;")
        conn.execute("PRAGMA secure_delete = ON;")
        conn.execute("VACUUM;")
        return True
    except sqlite3.OperationalError:
        return False
    finally:
        conn.close()


class ErasureManager:
    """Orchestrates complete, verifiable erasure of user X across all stores."""

    def __init__(
        self,
        db: ShieldDatabase,
        master_key: bytes,
        vault: TokenVault,
        consents: ConsentRegistry,
        audit: AuditLogger,
    ) -> None:
        self.db = db
        self._master_key = master_key
        self.vault = vault
        self.consents = consents
        self.audit = audit
        self._hooks: list[tuple[str, ErasureHook]] = []
        self._hooks_by_name: dict[str, ErasureHook] = {}
        self.db.execute_script(_ERASURE_SCHEMA)
        self._migrate_legacy_receipts_table()

    def _migrate_legacy_receipts_table(self) -> None:
        with self.db.lock:
            cols = {
                r["name"]
                for r in self.db.conn.execute("PRAGMA table_info(erasure_receipts)").fetchall()
            }
            if "complete" not in cols:
                self.db.conn.execute(
                    "ALTER TABLE erasure_receipts ADD COLUMN complete INTEGER NOT NULL DEFAULT 1"
                )

    def register_hook(self, name: str, hook: ErasureHook) -> None:
        """Register a downstream processor/store erasure callback (e.g., vector DB, cache)."""
        if name in self._hooks_by_name:
            raise ValueError(f"Erasure hook '{name}' is already registered")
        self._hooks.append((name, hook))
        self._hooks_by_name[name] = hook

    def _sign(self, payload_json: str) -> str:
        return hmac.new(
            self._master_key, payload_json.encode("utf-8"), hashlib.sha256
        ).hexdigest()

    def verify_receipt(self, receipt: dict[str, Any]) -> bool:
        """Verify HMAC signature on an erasure receipt."""
        sig = receipt.get("signature_hmac")
        if not isinstance(sig, str):
            return False
        unsigned = {k: v for k, v in receipt.items() if k != "signature_hmac"}
        canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":"))
        return hmac.compare_digest(self._sign(canonical), sig)

    def _record_pending_hook(self, erasure_id: str, hook_name: str, user_id: str, error: str) -> str:
        outbox_id = f"obx_{uuid.uuid4().hex[:16]}"
        aad = f"{outbox_id}:{hook_name}".encode("utf-8")
        ct, nonce, tag, alg = self.vault.encrypt_service_blob(user_id.encode("utf-8"), aad)
        now = time.time()
        with self.db.lock:
            self.db.conn.execute(
                """
                INSERT INTO erasure_outbox
                    (outbox_id, erasure_id, hook_name, target_enc, nonce, tag, algorithm,
                     attempts, last_error, status, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, 'pending', ?, ?)
                """,
                (outbox_id, erasure_id, hook_name, ct, nonce, tag, alg, error[:500], now, now),
            )
        return outbox_id

    def erase_user(
        self,
        user_id: str,
        *,
        reason: str = "data_principal_erasure_request",
        vacuum: bool = True,
    ) -> dict[str, Any]:
        """Delete user X everywhere and return a signed, PII-free compliance receipt.

        Raises `KeyMismatchError` immediately if `master_key` does not match the DB fingerprint.
        When any downstream hook fails, the failure is persisted in `erasure_outbox` for retry
        and the receipt explicitly reports `complete: false, status: "partial_pending"`.
        """
        if not isinstance(user_id, str) or not user_id.strip():
            raise ValueError("user_id must be a non-empty string")

        # Hard guarantee: never silently return 0 deletions under the wrong master key.
        self.db.assert_master_key_matches(self._master_key)

        erasure_id = f"ers_{uuid.uuid4().hex[:16]}"
        ts = time.time()

        # 1. Core DB erasure (vault tokens, cache, DEK shred, consents, audit salt).
        vault_stats = self.vault.shred_user(user_id)
        consents_deleted = self.consents.erase_user_consents(user_id)
        audit_stats = self.audit.unlink_user(user_id)

        # 2. Downstream hooks execute outside `db.lock`; failures go to encrypted outbox.
        hook_results: dict[str, dict[str, Any]] = {}
        pending_hooks: list[str] = []
        for name, hook in self._hooks:
            try:
                res = hook(user_id)
                hook_results[name] = {
                    "status": "ok",
                    "detail": res if isinstance(res, dict) else {"result": res},
                }
            except Exception as exc:
                outbox_id = self._record_pending_hook(erasure_id, name, user_id, str(exc))
                pending_hooks.append(name)
                hook_results[name] = {
                    "status": "pending_retry",
                    "outbox_id": outbox_id,
                    "error": str(exc),
                }

        # 3. Run VACUUM outside the global RLock using a dedicated SQLite connection.
        vacuumed = _vacuum_off_lock(self.db) if vacuum else False

        # 4. Confirm audit hash chain + anchor remain intact after unlinking.
        chain_check = self.audit.verify_chain_detailed()
        complete = len(pending_hooks) == 0 and bool(chain_check["valid"])

        summary: dict[str, Any] = {
            "erasure_id": erasure_id,
            "timestamp": ts,
            "reason": reason,
            "complete": complete,
            "status": "complete" if complete else "partial_pending",
            "pending_hooks": pending_hooks,
            "vault_tokens_deleted": vault_stats["vault_tokens_deleted"],
            "cached_payloads_deleted": vault_stats["cached_payloads_deleted"],
            "keys_shredded": vault_stats["keys_shredded"],
            "consents_deleted": consents_deleted,
            "audit_salts_deleted": audit_stats["audit_salts_deleted"],
            "audit_entries_unlinked": audit_stats["audit_entries_unlinked"],
            "downstream_hooks": hook_results,
            "sqlite_vacuumed": vacuumed,
            "audit_chain_intact": bool(chain_check["valid"]),
            "audit_chain_entries": int(chain_check["entries_checked"]),
        }
        canonical = json.dumps(summary, sort_keys=True, separators=(",", ":"))
        signature = self._sign(canonical)

        with self.db.lock:
            self.db.conn.execute(
                """
                INSERT INTO erasure_receipts
                    (erasure_id, timestamp, reason, complete, summary_json, signature_hmac)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (erasure_id, ts, reason, 1 if complete else 0, canonical, signature),
            )

        receipt = dict(summary)
        receipt["signature_hmac"] = signature
        return receipt

    def retry_outbox(self, limit: int = 50) -> dict[str, Any]:
        """Retry pending downstream erasure hooks and wipe encrypted targets upon success."""
        self.db.assert_master_key_matches(self._master_key)
        with self.db.lock:
            rows = self.db.conn.execute(
                """
                SELECT outbox_id, erasure_id, hook_name, target_enc, nonce, tag, algorithm, attempts
                FROM erasure_outbox
                WHERE status = 'pending'
                ORDER BY created_at ASC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

        succeeded = 0
        still_pending = 0
        results: list[dict[str, Any]] = []

        for r in rows:
            outbox_id = r["outbox_id"]
            hook_name = r["hook_name"]
            hook = self._hooks_by_name.get(hook_name)
            now = time.time()
            if hook is None:
                still_pending += 1
                results.append({"outbox_id": outbox_id, "hook": hook_name, "status": "no_hook_registered"})
                continue

            aad = f"{outbox_id}:{hook_name}".encode("utf-8")
            try:
                user_id = self.vault.decrypt_service_blob(
                    r["target_enc"], r["nonce"], r["tag"], aad, r["algorithm"]
                ).decode("utf-8")
                hook(user_id)
                with self.db.lock:
                    # Scrub encrypted target immediately on successful hook completion.
                    self.db.conn.execute(
                        """
                        UPDATE erasure_outbox
                        SET target_enc = NULL, nonce = NULL, tag = NULL,
                            status = 'completed', last_error = NULL,
                            attempts = attempts + 1, updated_at = ?
                        WHERE outbox_id = ?
                        """,
                        (now, outbox_id),
                    )
                succeeded += 1
                results.append({"outbox_id": outbox_id, "hook": hook_name, "status": "completed"})
            except Exception as exc:
                with self.db.lock:
                    self.db.conn.execute(
                        """
                        UPDATE erasure_outbox
                        SET last_error = ?, attempts = attempts + 1, updated_at = ?
                        WHERE outbox_id = ?
                        """,
                        (str(exc)[:500], now, outbox_id),
                    )
                still_pending += 1
                results.append(
                    {"outbox_id": outbox_id, "hook": hook_name, "status": "pending_retry", "error": str(exc)}
                )

        return {
            "processed": len(rows),
            "succeeded": succeeded,
            "still_pending": still_pending,
            "results": results,
        }

    def list_pending_outbox(self) -> list[dict[str, Any]]:
        """List pending erasure outbox items (metadata only; never returns encrypted target)."""
        with self.db.lock:
            rows = self.db.conn.execute(
                """
                SELECT outbox_id, erasure_id, hook_name, attempts, last_error, status, created_at, updated_at
                FROM erasure_outbox
                WHERE status = 'pending'
                ORDER BY created_at ASC
                """
            ).fetchall()
        return [dict(r) for r in rows]

    def list_receipts(self, limit: int = 50) -> list[dict[str, Any]]:
        """List stored PII-free erasure receipts."""
        with self.db.lock:
            rows = self.db.conn.execute(
                "SELECT summary_json, signature_hmac FROM erasure_receipts "
                "ORDER BY timestamp DESC LIMIT ?",
                (limit,),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            item = json.loads(r["summary_json"])
            item["signature_hmac"] = r["signature_hmac"]
            out.append(item)
        return out
