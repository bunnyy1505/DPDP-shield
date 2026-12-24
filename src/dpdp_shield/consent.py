"""DPDP Act 2023 / Rules 2025 consent registry and tamper-evident audit log.

Privacy-engineering design:
- Never stores raw Data Principal IDs, prompts, responses, or PII values.
- Consent records are keyed by HMAC-SHA256 `user_hash`.
- Audit log entries form an append-only SHA-256 hash chain. Each row stores an
  unlinkable `subject_commitment = SHA-256(audit_salt || user_hash)` where
  `audit_salt` is stored in a separate erasable table. On one-call erasure, the
  user's `audit_salt` is deleted (cryptographic unlinking), so:
    1. No remaining record in the audit log can be linked back to user X.
    2. `verify_chain()` STILL passes 100% after erasure!
"""

from __future__ import annotations

import hashlib
import json
import secrets
import time
import uuid
from dataclasses import dataclass
from typing import Any

from .db import ShieldDatabase
from .vault import hash_user_id

_CONSENT_SCHEMA = """
CREATE TABLE IF NOT EXISTS consents (
    consent_id         TEXT PRIMARY KEY,
    user_hash          TEXT NOT NULL,
    purpose            TEXT NOT NULL,
    lawful_basis       TEXT NOT NULL,
    notice_version     TEXT NOT NULL,
    allowed_processors TEXT NOT NULL,
    status             TEXT NOT NULL,
    granted_at         REAL NOT NULL,
    expires_at         REAL,
    revoked_at         REAL
);

CREATE INDEX IF NOT EXISTS idx_consents_user_purpose
    ON consents (user_hash, purpose, status);

CREATE TABLE IF NOT EXISTS audit_salts (
    user_hash   TEXT PRIMARY KEY,
    audit_salt  TEXT NOT NULL,
    created_at  REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    seq                INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id         TEXT NOT NULL,
    timestamp          REAL NOT NULL,
    subject_commitment TEXT NOT NULL,
    consent_id         TEXT,
    purpose            TEXT NOT NULL,
    processor          TEXT NOT NULL,
    action             TEXT NOT NULL,
    pii_counts_json    TEXT NOT NULL,
    total_masked       INTEGER NOT NULL,
    latency_ms         REAL NOT NULL,
    prev_hash          TEXT NOT NULL,
    entry_hash         TEXT NOT NULL
);
"""

_GENESIS_HASH = "0" * 64


@dataclass(frozen=True, slots=True)
class ConsentCheckResult:
    allowed: bool
    consent_id: str | None
    reason: str
    purpose: str


class ConsentRegistry:
    """Tracks DPDP purpose-scoped consent artifacts and checks every LLM call."""

    def __init__(self, db: ShieldDatabase, master_key: bytes) -> None:
        self.db = db
        self._master_key = master_key
        self.db.execute_script(_CONSENT_SCHEMA)

    def _u_hash(self, user_id: str) -> str:
        return hash_user_id(self._master_key, user_id)

    def grant_consent(
        self,
        user_id: str,
        purpose: str,
        *,
        lawful_basis: str = "consent",
        notice_version: str = "dpdp-notice-v1",
        allowed_processors: list[str] | None = None,
        ttl_days: int | None = 365,
        consent_id: str | None = None,
    ) -> dict[str, Any]:
        """Record a new purpose-scoped consent grant."""
        purpose_clean = purpose.strip().lower()
        if not purpose_clean:
            raise ValueError("purpose must be non-empty")
        cid = consent_id or f"cns_{uuid.uuid4().hex[:16]}"
        u_hash = self._u_hash(user_id)
        now = time.time()
        expires_at = now + (ttl_days * 86400) if ttl_days is not None else None
        processors = sorted({p.strip().lower() for p in (allowed_processors or ["*"])})
        with self.db.lock:
            self.db.conn.execute(
                """
                INSERT INTO consents (
                    consent_id, user_hash, purpose, lawful_basis, notice_version,
                    allowed_processors, status, granted_at, expires_at, revoked_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'granted', ?, ?, NULL)
                """,
                (
                    cid,
                    u_hash,
                    purpose_clean,
                    lawful_basis,
                    notice_version,
                    json.dumps(processors),
                    now,
                    expires_at,
                ),
            )
        return {
            "consent_id": cid,
            "purpose": purpose_clean,
            "lawful_basis": lawful_basis,
            "notice_version": notice_version,
            "allowed_processors": processors,
            "status": "granted",
            "granted_at": now,
            "expires_at": expires_at,
        }

    def revoke_consent(self, user_id: str, consent_id: str | None = None, purpose: str | None = None) -> int:
        """Withdraw consent by ID or purpose for `user_id`."""
        u_hash = self._u_hash(user_id)
        now = time.time()
        with self.db.lock:
            if consent_id:
                cur = self.db.conn.execute(
                    "UPDATE consents SET status = 'revoked', revoked_at = ? "
                    "WHERE user_hash = ? AND consent_id = ? AND status = 'granted'",
                    (now, u_hash, consent_id),
                )
            elif purpose:
                cur = self.db.conn.execute(
                    "UPDATE consents SET status = 'revoked', revoked_at = ? "
                    "WHERE user_hash = ? AND purpose = ? AND status = 'granted'",
                    (now, u_hash, purpose.strip().lower()),
                )
            else:
                cur = self.db.conn.execute(
                    "UPDATE consents SET status = 'revoked', revoked_at = ? "
                    "WHERE user_hash = ? AND status = 'granted'",
                    (now, u_hash),
                )
            return cur.rowcount

    def check_consent(
        self,
        user_id: str,
        purpose: str,
        processor: str,
        consent_id: str | None = None,
    ) -> ConsentCheckResult:
        """Verify an active, non-expired consent authorizes `purpose` + `processor`."""
        purpose_clean = purpose.strip().lower()
        proc_clean = processor.strip().lower()
        u_hash = self._u_hash(user_id)
        now = time.time()
        with self.db.lock:
            if consent_id:
                rows = self.db.conn.execute(
                    """
                    SELECT consent_id, purpose, allowed_processors, status, expires_at
                    FROM consents
                    WHERE user_hash = ? AND consent_id = ?
                    """,
                    (u_hash, consent_id),
                ).fetchall()
            else:
                rows = self.db.conn.execute(
                    """
                    SELECT consent_id, purpose, allowed_processors, status, expires_at
                    FROM consents
                    WHERE user_hash = ? AND purpose = ? AND status = 'granted'
                    ORDER BY granted_at DESC
                    """,
                    (u_hash, purpose_clean),
                ).fetchall()

        if not rows:
            return ConsentCheckResult(False, None, "no_matching_consent", purpose_clean)

        for row in rows:
            if row["status"] != "granted":
                continue
            if row["purpose"] != purpose_clean:
                continue
            if row["expires_at"] is not None and row["expires_at"] <= now:
                continue
            allowed_procs = json.loads(row["allowed_processors"])
            if "*" in allowed_procs or proc_clean in allowed_procs:
                return ConsentCheckResult(True, row["consent_id"], "ok", purpose_clean)

        return ConsentCheckResult(False, None, "consent_expired_or_scope_mismatch", purpose_clean)

    def list_consents(self, user_id: str) -> list[dict[str, Any]]:
        """List consent artifacts for `user_id`."""
        u_hash = self._u_hash(user_id)
        with self.db.lock:
            rows = self.db.conn.execute(
                """
                SELECT consent_id, purpose, lawful_basis, notice_version,
                       allowed_processors, status, granted_at, expires_at, revoked_at
                FROM consents
                WHERE user_hash = ?
                ORDER BY granted_at DESC
                """,
                (u_hash,),
            ).fetchall()
        return [
            {
                "consent_id": r["consent_id"],
                "purpose": r["purpose"],
                "lawful_basis": r["lawful_basis"],
                "notice_version": r["notice_version"],
                "allowed_processors": json.loads(r["allowed_processors"]),
                "status": r["status"],
                "granted_at": r["granted_at"],
                "expires_at": r["expires_at"],
                "revoked_at": r["revoked_at"],
            }
            for r in rows
        ]

    def erase_user_consents(self, user_id: str) -> int:
        """Delete all consent records for `user_id`."""
        u_hash = self._u_hash(user_id)
        with self.db.lock:
            cur = self.db.conn.execute("DELETE FROM consents WHERE user_hash = ?", (u_hash,))
            return cur.rowcount


def _compute_entry_hash(
    prev_hash: str,
    request_id: str,
    timestamp: float,
    subject_commitment: str,
    consent_id: str | None,
    purpose: str,
    processor: str,
    action: str,
    pii_counts_json: str,
    total_masked: int,
    latency_ms: float,
) -> str:
    payload = json.dumps(
        [
            prev_hash,
            request_id,
            round(timestamp, 6),
            subject_commitment,
            consent_id or "",
            purpose,
            processor,
            action,
            pii_counts_json,
            total_masked,
            round(latency_ms, 3),
        ],
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class AuditLogger:
    """Append-only SHA-256 hash-chained audit logger with unlinkable erasure."""

    def __init__(self, db: ShieldDatabase, master_key: bytes) -> None:
        self.db = db
        self._master_key = master_key
        self.db.execute_script(_CONSENT_SCHEMA)

    def _u_hash(self, user_id: str) -> str:
        return hash_user_id(self._master_key, user_id)

    def _get_or_create_commitment(self, user_id: str) -> str:
        u_hash = self._u_hash(user_id)
        with self.db.lock:
            row = self.db.conn.execute(
                "SELECT audit_salt FROM audit_salts WHERE user_hash = ?", (u_hash,)
            ).fetchone()
            if row is not None:
                salt = row["audit_salt"]
            else:
                salt = secrets.token_hex(16)
                self.db.conn.execute(
                    "INSERT INTO audit_salts (user_hash, audit_salt, created_at) VALUES (?, ?, ?)",
                    (u_hash, salt, time.time()),
                )
        return hashlib.sha256(f"{salt}:{u_hash}".encode("utf-8")).hexdigest()

    def get_commitment_if_exists(self, user_id: str) -> str | None:
        u_hash = self._u_hash(user_id)
        with self.db.lock:
            row = self.db.conn.execute(
                "SELECT audit_salt FROM audit_salts WHERE user_hash = ?", (u_hash,)
            ).fetchone()
            if row is None:
                return None
            return hashlib.sha256(f"{row['audit_salt']}:{u_hash}".encode("utf-8")).hexdigest()

    def log_call(
        self,
        *,
        user_id: str,
        purpose: str,
        processor: str,
        action: str,
        pii_counts: dict[str, int] | None = None,
        consent_id: str | None = None,
        latency_ms: float = 0.0,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        """Append a tamper-evident audit entry containing zero raw PII."""
        req_id = request_id or f"req_{uuid.uuid4().hex[:16]}"
        ts = time.time()
        commitment = self._get_or_create_commitment(user_id)
        counts = dict(sorted((pii_counts or {}).items()))
        counts_json = json.dumps(counts, separators=(",", ":"))
        total_masked = sum(counts.values())

        with self.db.lock:
            self.db.conn.execute("BEGIN IMMEDIATE;")
            try:
                last = self.db.conn.execute(
                    "SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                prev_hash = last["entry_hash"] if last is not None else _GENESIS_HASH
                entry_hash = _compute_entry_hash(
                    prev_hash,
                    req_id,
                    ts,
                    commitment,
                    consent_id,
                    purpose,
                    processor,
                    action,
                    counts_json,
                    total_masked,
                    latency_ms,
                )
                cur = self.db.conn.execute(
                    """
                    INSERT INTO audit_log (
                        request_id, timestamp, subject_commitment, consent_id,
                        purpose, processor, action, pii_counts_json,
                        total_masked, latency_ms, prev_hash, entry_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        req_id,
                        ts,
                        commitment,
                        consent_id,
                        purpose,
                        processor,
                        action,
                        counts_json,
                        total_masked,
                        round(latency_ms, 3),
                        prev_hash,
                        entry_hash,
                    ),
                )
                seq = cur.lastrowid
                self.db.conn.execute("COMMIT;")
            except Exception:
                self.db.conn.execute("ROLLBACK;")
                raise

        return {
            "seq": seq,
            "request_id": req_id,
            "timestamp": ts,
            "subject_commitment": commitment,
            "consent_id": consent_id,
            "purpose": purpose,
            "processor": processor,
            "action": action,
            "pii_counts": counts,
            "total_masked": total_masked,
            "latency_ms": round(latency_ms, 3),
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
        }

    def unlink_user(self, user_id: str) -> dict[str, int]:
        """Cryptographically unlink `user_id` from all historical audit entries."""
        u_hash = self._u_hash(user_id)
        commitment = self.get_commitment_if_exists(user_id)
        linked_entries = 0
        with self.db.lock:
            if commitment is not None:
                linked_entries = int(
                    self.db.conn.execute(
                        "SELECT COUNT(*) FROM audit_log WHERE subject_commitment = ?",
                        (commitment,),
                    ).fetchone()[0]
                )
            cur = self.db.conn.execute(
                "DELETE FROM audit_salts WHERE user_hash = ?", (u_hash,)
            )
        return {
            "audit_salts_deleted": cur.rowcount,
            "audit_entries_unlinked": linked_entries,
        }

    def list_entries(self, limit: int = 100, user_id: str | None = None) -> list[dict[str, Any]]:
        """Return recent audit entries (optionally filtered for an active user)."""
        with self.db.lock:
            if user_id is not None:
                commitment = self.get_commitment_if_exists(user_id)
                if commitment is None:
                    return []
                rows = self.db.conn.execute(
                    "SELECT * FROM audit_log WHERE subject_commitment = ? ORDER BY seq DESC LIMIT ?",
                    (commitment, limit),
                ).fetchall()
            else:
                rows = self.db.conn.execute(
                    "SELECT * FROM audit_log ORDER BY seq DESC LIMIT ?", (limit,)
                ).fetchall()
        return [
            {
                "seq": r["seq"],
                "request_id": r["request_id"],
                "timestamp": r["timestamp"],
                "subject_commitment": r["subject_commitment"],
                "consent_id": r["consent_id"],
                "purpose": r["purpose"],
                "processor": r["processor"],
                "action": r["action"],
                "pii_counts": json.loads(r["pii_counts_json"]),
                "total_masked": r["total_masked"],
                "latency_ms": r["latency_ms"],
                "prev_hash": r["prev_hash"],
                "entry_hash": r["entry_hash"],
            }
            for r in rows
        ]

    def verify_chain(self) -> tuple[bool, int, int | None]:
        """Verify SHA-256 hash chain integrity. Returns `(valid, checked_count, broken_seq)`."""
        with self.db.lock:
            rows = self.db.conn.execute("SELECT * FROM audit_log ORDER BY seq ASC").fetchall()

        expected_prev = _GENESIS_HASH
        for r in rows:
            if r["prev_hash"] != expected_prev:
                return False, len(rows), r["seq"]
            recomputed = _compute_entry_hash(
                r["prev_hash"],
                r["request_id"],
                r["timestamp"],
                r["subject_commitment"],
                r["consent_id"],
                r["purpose"],
                r["processor"],
                r["action"],
                r["pii_counts_json"],
                r["total_masked"],
                r["latency_ms"],
            )
            if recomputed != r["entry_hash"]:
                return False, len(rows), r["seq"]
            expected_prev = r["entry_hash"]
        return True, len(rows), None
