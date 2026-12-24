"""Optional FastAPI/ASGI adapter with full route parity to `dpdp_shield.proxy`.

Requires `pip install "dpdp-shield[fastapi]"`.
"""

from __future__ import annotations

import json
from typing import Any

from .auth import AuthError, sign_user_token, verify_admin_token, verify_user_token
from .config import ShieldConfig
from .consent import ConsentAlreadyExistsError
from .db import KeyMismatchError
from .proxy import (
    _ANTHROPIC_FORWARD_HEADERS,
    _OPENAI_FORWARD_HEADERS,
    UpstreamConnectionPool,
    load_dashboard_html,
)
from .service import ConsentError, ShieldService


def create_fastapi_app(config: ShieldConfig | None = None) -> Any:
    try:
        from fastapi import FastAPI, Header, HTTPException, Query, Request
        from fastapi.responses import HTMLResponse, JSONResponse
    except ImportError as exc:  # pragma: no cover - optional dependency
        raise RuntimeError(
            "FastAPI is not installed. Run: pip install 'dpdp-shield[fastapi]'"
        ) from exc

    cfg = config if config is not None else ShieldConfig.from_env(server_mode=True)
    service = ShieldService(cfg)
    pool = UpstreamConnectionPool()
    app = FastAPI(title="DPDP Shield Proxy", version="0.1.0")
    app.state.shield = service
    app.state.pool = pool

    def _require_admin(authorization: str | None, x_admin: str | None) -> None:
        if not service.config.require_admin_auth and not service.config.admin_token:
            return
        try:
            verify_admin_token(service.config.admin_token, authorization, x_admin)
        except AuthError as exc:
            raise HTTPException(status_code=401, detail={"error": "unauthorized", "detail": str(exc)}) from exc

    def _resolve_user(
        x_dpdp_user_token: str | None,
        x_dpdp_user_id: str | None,
        x_dpdp_purpose: str | None,
    ) -> tuple[str, str]:
        tok = (x_dpdp_user_token or "").strip()
        purpose_hdr = (x_dpdp_purpose or "").strip()
        if tok:
            try:
                claims = verify_user_token(service.config.effective_user_token_secret, tok)
            except AuthError as exc:
                raise HTTPException(status_code=401, detail={"error": "unauthorized", "detail": str(exc)}) from exc
            tok_purpose = claims.get("purpose")
            if tok_purpose and purpose_hdr and purpose_hdr.lower() != str(tok_purpose).lower():
                raise HTTPException(status_code=401, detail={"error": "unauthorized", "detail": "purpose mismatch"})
            purpose = str(tok_purpose or purpose_hdr)
            if not purpose:
                raise HTTPException(status_code=400, detail="X-DPDP-Purpose required")
            return str(claims["sub"]), purpose
        if service.config.require_signed_user_token:
            raise HTTPException(status_code=401, detail={"error": "unauthorized", "detail": "X-DPDP-User-Token required"})
        uid = (x_dpdp_user_id or "").strip()
        if not uid or not purpose_hdr:
            raise HTTPException(status_code=400, detail="Headers X-DPDP-User-Id and X-DPDP-Purpose are required.")
        return uid, purpose_hdr

    async def _proxy(
        provider: str,
        upstream_path: str,
        request: Request,
        x_dpdp_user_token: str | None,
        x_dpdp_user_id: str | None,
        x_dpdp_purpose: str | None,
        x_dpdp_consent_id: str | None,
        x_dpdp_reversible: str | None,
        x_dpdp_unmask_response: str | None,
    ) -> JSONResponse:
        payload = await request.json()
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="JSON body must be an object")
        if payload.get("stream") is True:
            raise HTTPException(
                status_code=400,
                detail={"error": "streaming_not_supported", "detail": "Set stream=false when routing through DPDP Shield."},
            )
        user_id, purpose = _resolve_user(x_dpdp_user_token, x_dpdp_user_id, x_dpdp_purpose)
        reversible = (x_dpdp_reversible or "true").strip().lower() in {"1", "true", "yes"}
        unmask_resp = (
            (x_dpdp_unmask_response or "").strip().lower() in {"1", "true", "yes"}
            if x_dpdp_unmask_response is not None
            else service.config.unmask_response_default
        )

        try:
            sanitized, meta = service.prepare_llm_request(
                provider=provider,
                payload=payload,
                user_id=user_id,
                purpose=purpose,
                consent_id=x_dpdp_consent_id,
                reversible=reversible,
            )
        except ConsentError as exc:
            raise HTTPException(
                status_code=403,
                detail={"error": "consent_required", "reason": exc.reason, "purpose": exc.purpose},
            ) from exc

        headers = {
            "X-DPDP-Request-Id": meta["request_id"],
            "X-DPDP-Masked-Count": str(meta["total_masked"]),
            "X-DPDP-Audit-Seq": str(meta["audit_seq"]),
        }

        if service.config.use_mock_upstream:
            status_code = 200
            resp = service.mock_llm_response(provider, sanitized)
        else:
            allow = _OPENAI_FORWARD_HEADERS if provider == "openai" else _ANTHROPIC_FORWARD_HEADERS
            fwd = {h: request.headers[h] for h in allow if h in request.headers}
            base = (
                service.config.upstream_openai_url
                if provider == "openai"
                else service.config.upstream_anthropic_url
            )
            try:
                status_code, resp = pool.post_json(
                    base, upstream_path, sanitized, fwd, service.config.upstream_timeout_s
                )
            except Exception as exc:
                return JSONResponse(
                    status_code=502,
                    content={"error": "upstream_error", "detail": str(exc)},
                    headers=headers,
                )

        if status_code == 200 and reversible and unmask_resp:
            resp = service.finalize_llm_response(
                provider=provider, response=resp, user_id=user_id, unmask=True
            )
        return JSONResponse(status_code=status_code, content=resp, headers=headers)

    @app.get("/", response_class=HTMLResponse)
    @app.get("/dashboard", response_class=HTMLResponse)
    def dashboard() -> HTMLResponse:
        return HTMLResponse(content=load_dashboard_html().decode("utf-8"))

    @app.post("/v1/auth/sign-user")
    def sign_user(
        body: dict[str, Any],
        authorization: str | None = Header(default=None),
        x_dpdp_admin_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _require_admin(authorization, x_dpdp_admin_token)
        try:
            tok = sign_user_token(
                service.config.effective_user_token_secret,
                str(body["user_id"]),
                purpose=body.get("purpose"),
                ttl_s=int(body.get("ttl_s", 3600)),
            )
        except (KeyError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"token": tok, "user_id": body["user_id"], "purpose": body.get("purpose")}

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "dpdp-shield"}

    @app.get("/v1/metrics")
    def metrics(
        authorization: str | None = Header(default=None),
        x_dpdp_admin_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _require_admin(authorization, x_dpdp_admin_token)
        return service.metrics_snapshot()

    @app.post("/v1/consents", status_code=201)
    def grant_consent(
        body: dict[str, Any],
        authorization: str | None = Header(default=None),
        x_dpdp_admin_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _require_admin(authorization, x_dpdp_admin_token)
        try:
            ttl_arg = body["ttl_days"] if "ttl_days" in body else ...
            return service.consents.grant_consent(
                str(body["user_id"]),
                str(body["purpose"]),
                allowed_processors=body.get("allowed_processors"),
                lawful_basis=str(body.get("lawful_basis", "consent")),
                notice_version=str(body.get("notice_version", "dpdp-notice-v1")),
                ttl_days=ttl_arg,
                consent_id=body.get("consent_id"),
            )
        except ConsentAlreadyExistsError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except (KeyError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/v1/consents/{user_id}")
    def list_consents(
        user_id: str,
        authorization: str | None = Header(default=None),
        x_dpdp_admin_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _require_admin(authorization, x_dpdp_admin_token)
        return {"consents": service.consents.list_consents(user_id)}

    @app.post("/v1/consents/revoke")
    def revoke_consent(
        body: dict[str, Any],
        authorization: str | None = Header(default=None),
        x_dpdp_admin_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _require_admin(authorization, x_dpdp_admin_token)
        return {
            "revoked_count": service.consents.revoke_consent(
                str(body["user_id"]),
                consent_id=body.get("consent_id"),
                purpose=body.get("purpose"),
            )
        }

    @app.post("/v1/shield/mask")
    def shield_mask(
        body: dict[str, Any],
        authorization: str | None = Header(default=None),
        x_dpdp_admin_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _require_admin(authorization, x_dpdp_admin_token)
        res = service.vault.mask(
            str(body.get("user_id", "anonymous")),
            str(body.get("text", "")),
            reversible=bool(body.get("reversible", True)),
        )
        return {
            "masked_text": res.masked_text,
            "entity_counts": res.entity_counts,
            "matches": [
                {
                    "entity_type": m.entity_type,
                    "start": m.start,
                    "end": m.end,
                    "confidence": m.confidence,
                    "validator": m.validator,
                }
                for m in res.matches
            ],
        }

    @app.post("/v1/shield/unmask")
    def shield_unmask(
        body: dict[str, Any],
        authorization: str | None = Header(default=None),
        x_dpdp_admin_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _require_admin(authorization, x_dpdp_admin_token)
        return {"unmasked_text": service.vault.unmask(str(body["user_id"]), str(body.get("text", "")))}

    @app.get("/v1/audit")
    def list_audit(
        limit: int = Query(default=100, ge=1, le=1000),
        user_id: str | None = Query(default=None),
        authorization: str | None = Header(default=None),
        x_dpdp_admin_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _require_admin(authorization, x_dpdp_admin_token)
        return {"entries": service.audit.list_entries(limit=limit, user_id=user_id)}

    @app.get("/v1/audit/verify")
    def verify_audit(
        authorization: str | None = Header(default=None),
        x_dpdp_admin_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _require_admin(authorization, x_dpdp_admin_token)
        return service.audit.verify_chain_detailed()

    @app.delete("/v1/users/{user_id}")
    def erase_user(
        user_id: str,
        reason: str = "data_principal_erasure_request",
        authorization: str | None = Header(default=None),
        x_dpdp_admin_token: str | None = Header(default=None),
    ) -> JSONResponse:
        _require_admin(authorization, x_dpdp_admin_token)
        try:
            receipt = service.erase_user(user_id, reason=reason)
        except KeyMismatchError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc
        return JSONResponse(status_code=200 if receipt.get("complete") else 202, content=receipt)

    @app.get("/v1/erasure/receipts")
    def erasure_receipts(
        limit: int = Query(default=50, ge=1, le=500),
        authorization: str | None = Header(default=None),
        x_dpdp_admin_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _require_admin(authorization, x_dpdp_admin_token)
        return {
            "receipts": service.erasure.list_receipts(limit=limit),
            "pending_outbox": service.erasure.list_pending_outbox(),
        }

    @app.post("/v1/erasure/retry")
    def erasure_retry(
        body: dict[str, Any] | None = None,
        authorization: str | None = Header(default=None),
        x_dpdp_admin_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _require_admin(authorization, x_dpdp_admin_token)
        lim = int((body or {}).get("limit", 50))
        return service.erasure.retry_outbox(limit=lim)

    @app.get("/v1/cache/{cache_id}")
    def get_cache(
        cache_id: str,
        user_id: str = Query(...),
        authorization: str | None = Header(default=None),
        x_dpdp_admin_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _require_admin(authorization, x_dpdp_admin_token)
        if not service.config.enable_request_cache:
            raise HTTPException(status_code=404, detail="request_cache_disabled")
        raw = service.vault.get_cached_payload(cache_id, user_id)
        if raw is None:
            raise HTTPException(status_code=404, detail="cache_entry_not_found")
        return {"cache_id": cache_id, "payload": json.loads(raw)}

    @app.post("/v1/chat/completions")
    async def chat_completions(
        request: Request,
        x_dpdp_user_token: str | None = Header(default=None),
        x_dpdp_user_id: str | None = Header(default=None),
        x_dpdp_purpose: str | None = Header(default=None),
        x_dpdp_consent_id: str | None = Header(default=None),
        x_dpdp_reversible: str | None = Header(default=None),
        x_dpdp_unmask_response: str | None = Header(default=None),
    ) -> JSONResponse:
        return await _proxy(
            "openai",
            "/v1/chat/completions",
            request,
            x_dpdp_user_token,
            x_dpdp_user_id,
            x_dpdp_purpose,
            x_dpdp_consent_id,
            x_dpdp_reversible,
            x_dpdp_unmask_response,
        )

    @app.post("/v1/messages")
    async def anthropic_messages(
        request: Request,
        x_dpdp_user_token: str | None = Header(default=None),
        x_dpdp_user_id: str | None = Header(default=None),
        x_dpdp_purpose: str | None = Header(default=None),
        x_dpdp_consent_id: str | None = Header(default=None),
        x_dpdp_reversible: str | None = Header(default=None),
        x_dpdp_unmask_response: str | None = Header(default=None),
    ) -> JSONResponse:
        return await _proxy(
            "anthropic",
            "/v1/messages",
            request,
            x_dpdp_user_token,
            x_dpdp_user_id,
            x_dpdp_purpose,
            x_dpdp_consent_id,
            x_dpdp_reversible,
            x_dpdp_unmask_response,
        )

    return app
