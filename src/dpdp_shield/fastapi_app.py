"""Optional FastAPI/ASGI adapter for DPDP Shield.

Requires `pip install "dpdp-shield[fastapi]"`. The core proxy works with zero
external dependencies via `dpdp_shield.proxy`.
"""

from __future__ import annotations

from typing import Any

from .config import ShieldConfig
from .service import ConsentError, ShieldService


def create_fastapi_app(config: ShieldConfig | None = None) -> Any:
    try:
        from fastapi import FastAPI, Header, HTTPException, Request
        from fastapi.responses import JSONResponse
    except ImportError as exc:  # pragma: no cover - optional dependency
        raise RuntimeError(
            "FastAPI is not installed. Run: pip install 'dpdp-shield[fastapi]'"
        ) from exc

    service = ShieldService(config or ShieldConfig.from_env())
    app = FastAPI(title="DPDP Shield Proxy", version="0.1.0")
    app.state.shield = service

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "dpdp-shield"}

    @app.get("/v1/metrics")
    def metrics() -> dict[str, Any]:
        return service.metrics_snapshot()

    @app.post("/v1/consents", status_code=201)
    def grant_consent(body: dict[str, Any]) -> dict[str, Any]:
        return service.consents.grant_consent(
            str(body["user_id"]),
            str(body["purpose"]),
            lawful_basis=str(body.get("lawful_basis", "consent")),
            notice_version=str(body.get("notice_version", "dpdp-notice-v1")),
            allowed_processors=body.get("allowed_processors"),
            ttl_days=body.get("ttl_days", 365),
        )

    @app.get("/v1/audit/verify")
    def verify_audit() -> dict[str, Any]:
        ok, checked, broken_seq = service.audit.verify_chain()
        return {"valid": ok, "entries_checked": checked, "broken_seq": broken_seq}

    @app.delete("/v1/users/{user_id}")
    def erase_user(user_id: str, reason: str = "data_principal_erasure_request") -> dict[str, Any]:
        return service.erase_user(user_id, reason=reason)

    @app.post("/v1/chat/completions")
    async def chat_completions(
        request: Request,
        x_dpdp_user_id: str = Header(default=""),
        x_dpdp_purpose: str = Header(default=""),
        x_dpdp_consent_id: str | None = Header(default=None),
    ) -> JSONResponse:
        if not x_dpdp_user_id or not x_dpdp_purpose:
            raise HTTPException(
                status_code=400,
                detail="Headers X-DPDP-User-Id and X-DPDP-Purpose are required.",
            )
        payload = await request.json()
        try:
            sanitized, meta = service.prepare_llm_request(
                provider="openai",
                payload=payload,
                user_id=x_dpdp_user_id,
                purpose=x_dpdp_purpose,
                consent_id=x_dpdp_consent_id,
            )
        except ConsentError as exc:
            raise HTTPException(
                status_code=403,
                detail={"error": "consent_required", "reason": exc.reason, "purpose": exc.purpose},
            ) from exc

        resp = service.mock_llm_response("openai", sanitized)
        resp = service.finalize_llm_response(
            provider="openai", response=resp, user_id=x_dpdp_user_id, unmask=True
        )
        return JSONResponse(
            content=resp,
            headers={
                "X-DPDP-Request-Id": meta["request_id"],
                "X-DPDP-Masked-Count": str(meta["total_masked"]),
                "X-DPDP-Overhead-Ms": str(meta["shield_overhead_ms"]),
            },
        )

    return app
