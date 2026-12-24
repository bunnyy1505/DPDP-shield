"""One-call Data Principal erasure coordinator (DPDP Act 2023 §12 Right to Erasure)."""

from __future__ import annotations

import hashlib
import hmac
import json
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
    summary_json   TEXT NOT NULL,
    signature_hmac TEXT NOT NULL
);
"""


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
        self.db.execute_script(_ERASURE_SCHEMA)

    def register_hook(self, name: str, hook: ErasureHook) -> None:
        """Register a downstream processor/store erasure callback (e.g., vector DB, cache)."""
        self._hooks.append((name, hook))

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

    def erase_user(
        self,
        user_id: str,
        *,
        reason: str = "data_principal_erasure_request",
        vacuum: bool = True,
    ) -> dict[str, Any]:
        """Delete user X everywhere and return a signed, PII-free compliance receipt."""
        if not user_id or not user_id.strip():
            raise ValueError("user_id must be non-empty")

        erasure_id = f"ers_{uuid.uuid4().hex[:16]}"
        ts = time.time()

        # 1. Vault tokens, encrypted request cache, LRU memory cache, and per-user DEK.
        vault_stats = self.vault.shred_user(user_id)

        # 2. Purpose-scoped consent records.
        consents_deleted = self.consents.erase_user_consents(user_id)

        # 3. Cryptographically unlink user from append-only audit log.
        audit_stats = self.audit.unlink_user(user_id)

        # 4. Trigger downstream processor/store erasure hooks.
        hook_results: dict[str, dict[str, Any]] = {}
        for name, hook in self._hooks:
            try:
                res = hook(user_id)
                hook_results[name] = {
                    "status": "ok",
                    "detail": res if isinstance(res, dict) else {"result": res},
                }
            except Exception as exc:
                hook_results[name] = {"status": "error", "error": str(exc)}

        # 5. Reclaim and scrub freed SQLite pages on disk when requested.
        vacuumed = False
        if vacuum and not self.db.is_memory:
            with self.db.lock:
                self.db.conn.execute("VACUUM;")
            vacuumed = True

        # 6. Confirm audit chain integrity remains intact after unlinking.
        chain_ok, chain_count, _ = self.audit.verify_chain()

        summary: dict[str, Any] = {
            "erasure_id": erasure_id,
            "timestamp": ts,
            "reason": reason,
            "vault_tokens_deleted": vault_stats["vault_tokens_deleted"],
            "cached_payloads_deleted": vault_stats["cached_payloads_deleted"],
            "keys_shredded": vault_stats["keys_shredded"],
            "consents_deleted": consents_deleted,
            "audit_salts_deleted": audit_stats["audit_salts_deleted"],
            "audit_entries_unlinked": audit_stats["audit_entries_unlinked"],
            "downstream_hooks": hook_results,
            "sqlite_vacuumed": vacuumed,
            "audit_chain_intact": chain_ok,
            "audit_chain_entries": chain_count,
        }
        canonical = json.dumps(summary, sort_keys=True, separators=(",", ":"))
        signature = self._sign(canonical)

        with self.db.lock:
            self.db.conn.execute(
                """
                INSERT INTO erasure_receipts (erasure_id, timestamp, reason, summary_json, signature_hmac)
                VALUES (?, ?, ?, ?, ?)
                """,
                (erasure_id, ts, reason, canonical, signature),
            )

        receipt = dict(summary)
        receipt["signature_hmac"] = signature
        return receipt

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
