"""Authentication helpers: admin bearer tokens and HMAC-signed user-context tokens."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any


class AuthError(PermissionError):
    """Raised when admin or user-context authentication fails."""


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    pad = "=" * ((4 - len(encoded) % 4) % 4)
    return base64.urlsafe_b64decode(encoded + pad)


def sign_user_token(
    secret: bytes,
    user_id: str,
    *,
    purpose: str | None = None,
    ttl_s: int = 3600,
) -> str:
    """Mint a short-lived HMAC-SHA256 signed user-context token (`payload.sig`)."""
    if not user_id or not user_id.strip():
        raise ValueError("user_id must be non-empty")
    if isinstance(ttl_s, bool) or not isinstance(ttl_s, int) or ttl_s <= 0:
        raise ValueError("ttl_s must be a positive integer")
    claims: dict[str, Any] = {
        "sub": user_id.strip(),
        "exp": int(time.time()) + ttl_s,
    }
    if purpose is not None and purpose.strip():
        claims["purpose"] = purpose.strip().lower()
    payload_b64 = _b64url_encode(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    sig = hmac.new(secret, payload_b64.encode("ascii"), hashlib.sha256).digest()
    return f"{payload_b64}.{_b64url_encode(sig)}"


def verify_user_token(secret: bytes, token: str) -> dict[str, Any]:
    """Verify HMAC signature and expiry of a signed user-context token."""
    if not token or token.count(".") != 1:
        raise AuthError("Invalid user token format")
    payload_b64, sig_b64 = token.split(".", 1)
    expected_sig = hmac.new(secret, payload_b64.encode("ascii"), hashlib.sha256).digest()
    try:
        provided_sig = _b64url_decode(sig_b64)
    except Exception as exc:
        raise AuthError("Invalid user token encoding") from exc
    if not hmac.compare_digest(expected_sig, provided_sig):
        raise AuthError("Invalid user token signature")
    try:
        claims = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception as exc:
        raise AuthError("Invalid user token payload") from exc
    if not isinstance(claims, dict) or not isinstance(claims.get("sub"), str) or not claims["sub"].strip():
        raise AuthError("User token missing subject")
    exp = claims.get("exp")
    if not isinstance(exp, (int, float)) or exp <= time.time():
        raise AuthError("User token expired")
    return claims


def verify_admin_token(expected_token: str | None, authorization: str | None, x_admin: str | None) -> None:
    """Verify admin authentication via `X-DPDP-Admin-Token` or `Authorization: Bearer <token>`."""
    if not expected_token:
        raise AuthError("Admin authentication is required but DPDP_ADMIN_TOKEN is not configured")
    candidate = ""
    if x_admin:
        candidate = x_admin.strip()
    elif authorization and authorization.lower().startswith("bearer "):
        candidate = authorization[7:].strip()
    if not candidate or not hmac.compare_digest(candidate, expected_token):
        raise AuthError("Unauthorized: invalid or missing admin token")
