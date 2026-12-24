"""Core orchestration service for DPDP Shield proxy, consent, and erasure."""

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
from .vault import TokenVault


class ConsentError(PermissionError):
    """Raised when an LLM call lacks valid purpose-scoped consent."""

    def __init__(self, reason: str, purpose: str) -> None:
        super().__init__(f"Consent check failed ({reason}) for purpose '{purpose}'")
        self.reason = reason
        self.purpose = purpose


class ShieldService:
    """Thread-safe facade combining detector, vault, consent, audit, and erasure."""

    def __init__(self, config: ShieldConfig | None = None) -> None:
        self.config = config or ShieldConfig()
        self.db = ShieldDatabase(self.config.db_path)
        self.detector = PIIDetector(min_confidence=self.config.min_confidence)
        self.vault = TokenVault(self.db, self.config.master_key, self.detector)
        self.consents = ConsentRegistry(self.db, self.config.master_key)
        self.audit = AuditLogger(self.db, self.config.master_key)
        self.erasure = ErasureManager(
            self.db, self.config.master_key, self.vault, self.consents, self.audit
        )
        self._metrics_lock = threading.Lock()
        self._requests_total = 0
        self._consent_blocked_total = 0
        self._pii_masked_total = 0
        self._pii_by_type: dict[str, int] = {}
        self._erasure_total = 0
        self._total_shield_ms = 0.0

    def close(self) -> None:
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
            }

    def _mask_content_field(
        self, user_id: str, content: Any, reversible: bool, agg_counts: dict[str, int]
    ) -> Any:
        if isinstance(content, str):
            res = self.vault.mask(user_id, content, reversible=reversible)
            for k, v in res.entity_counts.items():
                agg_counts[k] = agg_counts.get(k, 0) + v
            return res.masked_text
        if isinstance(content, list):
            new_blocks = []
            for block in content:
                if isinstance(block, dict) and isinstance(block.get("text"), str):
                    res = self.vault.mask(user_id, block["text"], reversible=reversible)
                    for k, v in res.entity_counts.items():
                        agg_counts[k] = agg_counts.get(k, 0) + v
                    copied = dict(block)
                    copied["text"] = res.masked_text
                    new_blocks.append(copied)
                else:
                    new_blocks.append(block)
            return new_blocks
        return content

    def _unmask_content_field(self, user_id: str, content: Any) -> Any:
        if isinstance(content, str):
            return self.vault.unmask(user_id, content)
        if isinstance(content, list):
            out = []
            for block in content:
                if isinstance(block, dict) and isinstance(block.get("text"), str):
                    copied = dict(block)
                    copied["text"] = self.vault.unmask(user_id, block["text"])
                    out.append(copied)
                else:
                    out.append(block)
            return out
        return content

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
        """Enforce consent, mask all text fields, cache encrypted request, return `(sanitized, meta)`."""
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

        sanitized = json.loads(json.dumps(payload))  # deep copy plain JSON
        agg_counts: dict[str, int] = {}

        # Anthropic top-level `system` prompt.
        if "system" in sanitized:
            sanitized["system"] = self._mask_content_field(
                user_id, sanitized["system"], reversible, agg_counts
            )

        # OpenAI / Anthropic `messages` array.
        messages = sanitized.get("messages")
        if isinstance(messages, list):
            for msg in messages:
                if isinstance(msg, dict) and "content" in msg:
                    msg["content"] = self._mask_content_field(
                        user_id, msg["content"], reversible, agg_counts
                    )

        # OpenAI Responses API `input` field.
        if "input" in sanitized:
            sanitized["input"] = self._mask_content_field(
                user_id, sanitized["input"], reversible, agg_counts
            )

        # Store encrypted sanitized copy in short-TTL cache (erased on user deletion).
        self.vault.cache_payload(
            cache_id=req_id,
            user_id=user_id,
            purpose=purpose,
            payload_json=json.dumps(sanitized),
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
        """Optionally unmask placeholders in an OpenAI or Anthropic LLM response."""
        if not unmask:
            return response

        out = json.loads(json.dumps(response))
        if provider == "openai":
            for choice in out.get("choices", []):
                if isinstance(choice, dict) and isinstance(choice.get("message"), dict):
                    msg = choice["message"]
                    if "content" in msg:
                        msg["content"] = self._unmask_content_field(user_id, msg["content"])
        elif provider == "anthropic":
            if "content" in out:
                out["content"] = self._unmask_content_field(user_id, out["content"])
        return out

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

    def erase_user(self, user_id: str, reason: str = "data_principal_erasure_request") -> dict[str, Any]:
        receipt = self.erasure.erase_user(user_id, reason=reason)
        with self._metrics_lock:
            self._erasure_total += 1
        return receipt
