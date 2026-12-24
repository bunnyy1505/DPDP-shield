"""Core orchestration service for DPDP Shield proxy, consent, audit, and erasure."""

from __future__ import annotations

import json
import threading
import time
import uuid
from typing import Any

from .config import ShieldConfig
from .consent import AuditLogger, ConsentRegistry
from .db import ShieldDatabase
from .detector import PIIDetector
from .erasure import ErasureManager
from .vault import TokenVault, hash_user_id

# Protocol keys whose values are fixed structural identifiers (never user PII text).
_SKIP_MASK_KEYS: frozenset[str] = frozenset(
    {"model", "role", "type", "object", "finish_reason", "stop_reason", "media_type", "encoding_format"}
)

# Keys whose string values are often JSON-encoded dicts/lists (e.g. OpenAI tool_calls[].function.arguments).
_JSON_STRING_KEYS: frozenset[str] = frozenset({"arguments"})


class ConsentError(PermissionError):
    """Raised when an LLM call lacks valid purpose-scoped consent."""

    def __init__(self, reason: str, purpose: str) -> None:
        super().__init__(f"Consent check failed ({reason}) for purpose '{purpose}'")
        self.reason = reason
        self.purpose = purpose


def _is_base64_data_uri(value: str) -> bool:
    return len(value) > 256 and value.startswith("data:") and ";base64," in value[:96]


class ShieldService:
    """Thread-safe facade combining detector, vault, consent, audit, and erasure."""

    def __init__(self, config: ShieldConfig) -> None:
        self.config = config
        self.db = ShieldDatabase(self.config.db_path)
        try:
            self.detector = PIIDetector(min_confidence=self.config.min_confidence)
            self.vault = TokenVault(self.db, self.config.master_key, self.detector)
            self.consents = ConsentRegistry(
                self.db,
                self.config.master_key,
                default_ttl_days=self.config.default_consent_ttl_days,
                allow_wildcard=self.config.allow_wildcard_consent,
            )
            self.audit = AuditLogger(
                self.db,
                self.config.master_key,
                anchor_path=self.config.audit_anchor_path,
            )
            self.erasure = ErasureManager(
                self.db, self.config.master_key, self.vault, self.consents, self.audit
            )
        except Exception:
            self.db.close()
            raise
        self._metrics_lock = threading.Lock()
        self._requests_total = 0
        self._consent_blocked_total = 0
        self._pii_masked_total = 0
        self._pii_by_type: dict[str, int] = {}
        self._erasure_total = 0
        self._total_shield_ms = 0.0
        self._closed = False
        self._stop_event = threading.Event()
        self._purge_thread: threading.Thread | None = None
        if self.config.enable_request_cache and self.config.cache_purge_interval_s > 0:
            self._purge_thread = threading.Thread(
                target=self._run_cache_purger, name="dpdp-cache-purger", daemon=True
            )
            self._purge_thread.start()

    def _run_cache_purger(self) -> None:
        interval = self.config.cache_purge_interval_s
        while not self._stop_event.wait(interval):
            try:
                self.vault.purge_expired_cache()
            except Exception:
                continue

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._stop_event.set()
        if self._purge_thread is not None:
            self._purge_thread.join(timeout=2.0)
        if self.audit.anchor_path is not None:
            try:
                self.audit.write_anchor()
            except Exception:
                pass
        self.db.close()

    def _record_metrics(self, counts: dict[str, int], elapsed_ms: float, blocked: bool = False) -> None:
        with self._metrics_lock:
            self._requests_total += 1
            self._total_shield_ms += elapsed_ms
            if blocked:
                self._consent_blocked_total += 1
            for k, v in counts.items():
                self._pii_by_type[k] = self._pii_by_type.get(k, 0) + v
                self._pii_masked_total += v

    def metrics_snapshot(self) -> dict[str, Any]:
        with self._metrics_lock:
            avg_ms = (
                round(self._total_shield_ms / self._requests_total, 3)
                if self._requests_total
                else 0.0
            )
            return {
                "requests_total": self._requests_total,
                "consent_blocked_total": self._consent_blocked_total,
                "pii_masked_total": self._pii_masked_total,
                "pii_masked_by_type": dict(self._pii_by_type),
                "erasure_total": self._erasure_total,
                "avg_shield_overhead_ms": avg_ms,
                "request_cache_enabled": self.config.enable_request_cache,
            }

    def _mask_string(
        self, user_id: str, text: str, reversible: bool, agg_counts: dict[str, int]
    ) -> str:
        if not text or _is_base64_data_uri(text):
            return text
        res = self.vault.mask(user_id, text, reversible=reversible)
        for k, v in res.entity_counts.items():
            agg_counts[k] = agg_counts.get(k, 0) + v
        return res.masked_text

    def _mask_recursive(
        self,
        user_id: str,
        node: Any,
        reversible: bool,
        agg_counts: dict[str, int],
        *,
        key_name: str | None = None,
        is_root: bool = False,
    ) -> Any:
        if isinstance(node, str):
            if key_name in _JSON_STRING_KEYS:
                stripped = node.strip()
                if stripped.startswith(("{", "[")):
                    try:
                        parsed = json.loads(stripped)
                        masked_parsed = self._mask_recursive(
                            user_id, parsed, reversible, agg_counts
                        )
                        return json.dumps(masked_parsed, ensure_ascii=False)
                    except json.JSONDecodeError:
                        pass
            return self._mask_string(user_id, node, reversible, agg_counts)

        if isinstance(node, list):
            return [
                self._mask_recursive(user_id, item, reversible, agg_counts, key_name=key_name)
                for item in node
            ]

        if isinstance(node, dict):
            out: dict[str, Any] = {}
            for k, v in node.items():
                if is_root and k == "user" and isinstance(v, str):
                    # Pseudonymize OpenAI's top-level `user` field so raw emails/IDs never leave proxy.
                    digest = hash_user_id(self.config.master_key, v)
                    out[k] = f"dpdp_{digest[:16]}"
                    continue
                if k in _SKIP_MASK_KEYS and isinstance(v, str):
                    out[k] = v
                    continue
                out[k] = self._mask_recursive(
                    user_id, v, reversible, agg_counts, key_name=k
                )
            return out

        return node

    def _unmask_recursive(
        self, user_id: str, node: Any, *, key_name: str | None = None
    ) -> Any:
        if isinstance(node, str):
            if "<" not in node:
                return node
            if key_name in _JSON_STRING_KEYS:
                stripped = node.strip()
                if stripped.startswith(("{", "[")):
                    try:
                        parsed = json.loads(stripped)
                        unmasked_parsed = self._unmask_recursive(user_id, parsed)
                        return json.dumps(unmasked_parsed, ensure_ascii=False)
                    except json.JSONDecodeError:
                        pass
            return self.vault.unmask(user_id, node)

        if isinstance(node, list):
            return [self._unmask_recursive(user_id, item, key_name=key_name) for item in node]

        if isinstance(node, dict):
            out: dict[str, Any] = {}
            for k, v in node.items():
                if k in _SKIP_MASK_KEYS and isinstance(v, str):
                    out[k] = v
                    continue
                out[k] = self._unmask_recursive(user_id, v, key_name=k)
            return out

        return node

    def prepare_llm_request(
        self,
        *,
        provider: str,
        payload: dict[str, Any],
        user_id: str,
        purpose: str,
        consent_id: str | None = None,
        reversible: bool = True,
        require_consent: bool | None = None,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Enforce consent, recursively mask the full payload, audit, and return `(sanitized, meta)`."""
        t0 = time.perf_counter()
        req_id = f"req_{uuid.uuid4().hex[:16]}"
        enforce = self.config.require_consent if require_consent is None else require_consent
        checked_consent_id = consent_id

        if enforce:
            check = self.consents.check_consent(
                user_id=user_id,
                purpose=purpose,
                processor=provider,
                consent_id=consent_id,
            )
            if not check.allowed:
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                self.audit.log_call(
                    user_id=user_id,
                    purpose=purpose,
                    processor=provider,
                    action="blocked_no_consent",
                    pii_counts={},
                    consent_id=consent_id,
                    latency_ms=elapsed_ms,
                    request_id=req_id,
                )
                self._record_metrics({}, elapsed_ms, blocked=True)
                raise ConsentError(check.reason, purpose)
            checked_consent_id = check.consent_id

        agg_counts: dict[str, int] = {}
        sanitized = self._mask_recursive(
            user_id, payload, reversible, agg_counts, is_root=True
        )

        # Opt-in encrypted cache (disabled by default for data minimization).
        if self.config.enable_request_cache:
            self.vault.cache_payload(
                cache_id=req_id,
                user_id=user_id,
                purpose=purpose,
                payload_json=json.dumps(sanitized, ensure_ascii=False),
                ttl_s=self.config.request_cache_ttl_s,
            )

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        audit_entry = self.audit.log_call(
            user_id=user_id,
            purpose=purpose,
            processor=provider,
            action="forwarded_masked" if agg_counts else "forwarded_clean",
            pii_counts=agg_counts,
            consent_id=checked_consent_id,
            latency_ms=elapsed_ms,
            request_id=req_id,
        )
        self._record_metrics(agg_counts, elapsed_ms)

        meta = {
            "request_id": req_id,
            "consent_id": checked_consent_id,
            "purpose": purpose,
            "provider": provider,
            "pii_counts": agg_counts,
            "total_masked": sum(agg_counts.values()),
            "shield_overhead_ms": round(elapsed_ms, 3),
            "audit_seq": audit_entry["seq"],
            "reversible": reversible,
        }
        return sanitized, meta

    def finalize_llm_response(
        self, *, provider: str, response: dict[str, Any], user_id: str, unmask: bool = True
    ) -> dict[str, Any]:
        """Recursively unmask placeholders in LLM responses (incl. tool_calls & tool_use.input)."""
        if not unmask:
            return response
        return self._unmask_recursive(user_id, response)

    def mock_llm_response(self, provider: str, sanitized_payload: dict[str, Any]) -> dict[str, Any]:
        """Built-in mock upstream echoing masked prompt text (proves zero PII leaves proxy)."""
        last_text = ""
        messages = sanitized_payload.get("messages") or []
        for msg in reversed(messages):
            if isinstance(msg, dict) and msg.get("role") == "user":
                c = msg.get("content", "")
                if isinstance(c, str):
                    last_text = c
                elif isinstance(c, list):
                    last_text = " ".join(
                        b.get("text", "") for b in c if isinstance(b, dict) and b.get("type") == "text"
                    )
                break
        reply = f"[mock-llm saw sanitized prompt]: {last_text}"
        model = sanitized_payload.get("model", "dpdp-mock-1")
        if provider == "anthropic":
            return {
                "id": f"msg_{uuid.uuid4().hex[:12]}",
                "type": "message",
                "role": "assistant",
                "model": model,
                "content": [{"type": "text", "text": reply}],
                "stop_reason": "end_turn",
            }
        return {
            "id": f"chatcmpl-{uuid.uuid4().hex[:12]}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": model,
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": reply},
                    "finish_reason": "stop",
                }
            ],
        }

    def erase_user(
        self,
        user_id: str,
        reason: str = "data_principal_erasure_request",
        *,
        vacuum: bool = True,
    ) -> dict[str, Any]:
        receipt = self.erasure.erase_user(user_id, reason=reason, vacuum=vacuum)
        with self._metrics_lock:
            self._erasure_total += 1
        return receipt
