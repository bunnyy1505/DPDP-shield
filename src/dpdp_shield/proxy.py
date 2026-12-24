"""Zero-dependency HTTP LLM proxy server for DPDP Shield.

Hardened production controls:
- Admin authentication (`Authorization: Bearer` / `X-DPDP-Admin-Token`) on all
  consent, audit, erasure, unmask, cache, and metrics endpoints.
- HMAC-signed user-context tokens (`X-DPDP-User-Token`) on proxy routes.
- Upstream HTTP/HTTPS keep-alive connection pool with single stale-socket retry.
- Bounded-concurrency `ThreadingHTTPServer` (returns 503 instead of spawning unbounded threads).
- Explicit 400 rejection for `stream: true` requests (no broken SSE 502s).
- Server-only mock mode (`X-DPDP-Mock` header is intentionally ignored).
- Catch-all JSON error handling and strict boundary input validation.
"""

from __future__ import annotations

import http.client
import json
import queue
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .auth import AuthError, sign_user_token, verify_admin_token, verify_user_token

_DASHBOARD_PATH = Path(__file__).resolve().parent / "static" / "index.html"
_DASHBOARD_HTML: bytes | None = None


def load_dashboard_html() -> bytes:
    """Load and cache the self-contained DPDP Shield console HTML."""
    global _DASHBOARD_HTML
    if _DASHBOARD_HTML is None:
        _DASHBOARD_HTML = _DASHBOARD_PATH.read_bytes()
    return _DASHBOARD_HTML
from .config import ShieldConfig
from .consent import ConsentAlreadyExistsError
from .db import KeyMismatchError
from .service import ConsentError, ShieldService

# Headers allowed upstream — X-DPDP-* headers are intentionally NEVER forwarded!
_OPENAI_FORWARD_HEADERS = ("authorization", "openai-organization", "openai-project")
_ANTHROPIC_FORWARD_HEADERS = ("x-api-key", "anthropic-version", "anthropic-beta", "authorization")


class UpstreamConnectionPool:
    """Thread-safe keep-alive connection pool keyed by `(scheme, host, port)`."""

    def __init__(self, max_idle_per_host: int = 8) -> None:
        self._max_idle = max_idle_per_host
        self._lock = threading.Lock()
        self._pools: dict[tuple[str, str, int], queue.LifoQueue[http.client.HTTPConnection]] = {}

    def _get_queue(self, key: tuple[str, str, int]) -> queue.LifoQueue[http.client.HTTPConnection]:
        with self._lock:
            q = self._pools.get(key)
            if q is None:
                q = queue.LifoQueue(maxsize=self._max_idle)
                self._pools[key] = q
            return q

    def _acquire(
        self, key: tuple[str, str, int], timeout_s: float
    ) -> http.client.HTTPConnection:
        scheme, host, port = key
        q = self._get_queue(key)
        try:
            conn = q.get_nowait()
            conn.timeout = timeout_s
            return conn
        except queue.Empty:
            cls = http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection
            return cls(host, port, timeout=timeout_s)

    def _release(self, key: tuple[str, str, int], conn: http.client.HTTPConnection) -> None:
        q = self._get_queue(key)
        try:
            q.put_nowait(conn)
        except queue.Full:
            conn.close()

    def post_json(
        self,
        base_url: str,
        path: str,
        payload: dict[str, Any],
        headers: dict[str, str],
        timeout_s: float,
    ) -> tuple[int, dict[str, Any]]:
        parsed = urllib.parse.urlparse(base_url)
        scheme = parsed.scheme or "https"
        host = parsed.hostname or "localhost"
        port = parsed.port or (443 if scheme == "https" else 80)
        key = (scheme, host, port)
        full_path = f"{parsed.path.rstrip('/')}{path}"
        body = json.dumps(payload).encode("utf-8")
        req_headers = {
            "Content-Type": "application/json",
            "Content-Length": str(len(body)),
            "Accept": "application/json",
            "Connection": "keep-alive",
        }
        req_headers.update(headers)

        last_exc: Exception | None = None
        for _attempt in range(2):
            conn = self._acquire(key, timeout_s)
            try:
                conn.request("POST", full_path, body=body, headers=req_headers)
                resp = conn.getresponse()
                raw = resp.read()
                content_type = (resp.getheader("Content-Type") or "").lower()
                will_close = resp.will_close
                if will_close:
                    conn.close()
                else:
                    self._release(key, conn)
                if "text/event-stream" in content_type:
                    return 400, {
                        "error": "streaming_not_supported",
                        "detail": "Upstream returned SSE stream; set stream=false when calling DPDP Shield.",
                    }
                try:
                    data = json.loads(raw.decode("utf-8")) if raw else {}
                except (UnicodeDecodeError, json.JSONDecodeError):
                    return 502, {
                        "error": "upstream_invalid_json",
                        "upstream_status": resp.status,
                    }
                if not isinstance(data, dict):
                    return 502, {"error": "upstream_invalid_json", "upstream_status": resp.status}
                return resp.status, data
            except (http.client.HTTPException, OSError) as exc:
                last_exc = exc
                try:
                    conn.close()
                except Exception:
                    pass
                continue
        raise RuntimeError(f"Upstream request failed after retry: {last_exc}")

    def close_all(self) -> None:
        with self._lock:
            queues = list(self._pools.values())
            self._pools.clear()
        for q in queues:
            while True:
                try:
                    conn = q.get_nowait()
                    conn.close()
                except queue.Empty:
                    break


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer with a hard cap on concurrent in-flight requests."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], handler_cls: type[BaseHTTPRequestHandler], max_workers: int) -> None:
        self._concurrency = threading.BoundedSemaphore(max_workers)
        super().__init__(server_address, handler_cls)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._concurrency.acquire(blocking=False):
            try:
                body = b'{"error":"server_busy","detail":"Max concurrent requests reached"}'
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Type: application/json\r\n"
                    b"Retry-After: 1\r\n"
                    b"Content-Length: " + str(len(body)).encode("ascii") + b"\r\n"
                    b"Connection: close\r\n\r\n" + body
                )
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._concurrency.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._concurrency.release()


def _parse_int_param(qs: dict[str, list[str]], name: str, default: int, minimum: int, maximum: int) -> int:
    raw = qs.get(name, [None])[0]
    if raw is None:
        return default
    try:
        val = int(raw)
    except ValueError as exc:
        raise ValueError(f"Query parameter '{name}' must be an integer") from exc
    if val < minimum or val > maximum:
        raise ValueError(f"Query parameter '{name}' must be between {minimum} and {maximum}")
    return val


def _make_handler(
    service: ShieldService, pool: UpstreamConnectionPool
) -> type[BaseHTTPRequestHandler]:
    class ShieldRequestHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Suppress default stdout logging that might leak paths containing user IDs.
            return

        def _send_json(
            self,
            status: int,
            payload: dict[str, Any] | list[Any],
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _send_html(self, body: bytes) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            self.wfile.write(body)

        def _require_admin(self) -> None:
            if not service.config.require_admin_auth and not service.config.admin_token:
                return
            verify_admin_token(
                service.config.admin_token,
                self.headers.get("Authorization"),
                self.headers.get("X-DPDP-Admin-Token"),
            )

        def _resolve_user_and_purpose(self) -> tuple[str, str]:
            signed_tok = self.headers.get("X-DPDP-User-Token", "").strip()
            purpose_hdr = self.headers.get("X-DPDP-Purpose", "").strip()

            if signed_tok:
                claims = verify_user_token(service.config.effective_user_token_secret, signed_tok)
                user_id = str(claims["sub"])
                tok_purpose = claims.get("purpose")
                if tok_purpose and purpose_hdr and purpose_hdr.lower() != str(tok_purpose).lower():
                    raise AuthError("X-DPDP-Purpose does not match signed user token purpose claim")
                purpose = str(tok_purpose or purpose_hdr)
                if not purpose:
                    raise ValueError("Header 'X-DPDP-Purpose' (or token purpose claim) is required")
                return user_id, purpose

            if service.config.require_signed_user_token:
                raise AuthError("Header 'X-DPDP-User-Token' is required")

            user_id = self.headers.get("X-DPDP-User-Id", "").strip()
            if not user_id or not purpose_hdr:
                raise ValueError(
                    "Headers 'X-DPDP-User-Id' and 'X-DPDP-Purpose' are required for DPDP compliance."
                )
            return user_id, purpose_hdr

        def _read_json_body(self) -> dict[str, Any]:
            raw_len = self.headers.get("Content-Length")
            if not raw_len:
                return {}
            try:
                length = int(raw_len)
            except ValueError as exc:
                raise ValueError("Invalid Content-Length header") from exc
            if length < 0 or length > service.config.max_body_bytes:
                raise OverflowError("Request body exceeds max_body_bytes")
            raw = self.rfile.read(length)
            if not raw:
                return {}
            try:
                data = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ValueError("Invalid JSON body") from exc
            if not isinstance(data, dict):
                raise ValueError("JSON body must be an object")
            return data

        def _parse_bool_header(self, name: str, default: bool) -> bool:
            val = self.headers.get(name)
            if val is None:
                return default
            return val.strip().lower() in {"1", "true", "yes"}

        def _parse_timeout_header(self) -> float:
            raw = self.headers.get("X-DPDP-Timeout-S")
            if raw is None:
                return service.config.upstream_timeout_s
            try:
                val = float(raw)
            except ValueError as exc:
                raise ValueError("Header 'X-DPDP-Timeout-S' must be a number") from exc
            if val <= 0:
                raise ValueError("Header 'X-DPDP-Timeout-S' must be positive")
            return min(val, service.config.max_upstream_timeout_s)

        def _dispatch(self, fn: Any) -> None:
            try:
                fn()
            except AuthError as exc:
                self._send_json(401, {"error": "unauthorized", "detail": str(exc)})
            except ConsentError as exc:
                self._send_json(
                    403,
                    {"error": "consent_required", "reason": exc.reason, "purpose": exc.purpose},
                )
            except ConsentAlreadyExistsError as exc:
                self._send_json(409, {"error": "consent_exists", "detail": str(exc)})
            except KeyMismatchError as exc:
                self._send_json(500, {"error": "key_mismatch", "detail": str(exc)})
            except OverflowError as exc:
                self._send_json(413, {"error": "payload_too_large", "detail": str(exc)})
            except ValueError as exc:
                self._send_json(400, {"error": "bad_request", "detail": str(exc)})
            except Exception:
                self._send_json(500, {"error": "internal_server_error"})

        def do_GET(self) -> None:  # noqa: N802
            self._dispatch(self._handle_get)

        def do_POST(self) -> None:  # noqa: N802
            self._dispatch(self._handle_post)

        def do_DELETE(self) -> None:  # noqa: N802
            self._dispatch(self._handle_delete)

        def _handle_get(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            qs = urllib.parse.parse_qs(parsed.query)

            if path in ("/", "/dashboard"):
                self._send_html(load_dashboard_html())
                return

            if path == "/health":
                self._send_json(200, {"status": "ok", "service": "dpdp-shield"})
                return

            self._require_admin()

            if path == "/v1/metrics":
                self._send_json(200, service.metrics_snapshot())
                return

            if path == "/v1/audit":
                limit = _parse_int_param(qs, "limit", 100, 1, 1000)
                user_id = qs.get("user_id", [None])[0]
                self._send_json(
                    200, {"entries": service.audit.list_entries(limit=limit, user_id=user_id)}
                )
                return

            if path == "/v1/audit/verify":
                self._send_json(200, service.audit.verify_chain_detailed())
                return

            if path == "/v1/erasure/receipts":
                limit = _parse_int_param(qs, "limit", 50, 1, 500)
                self._send_json(
                    200,
                    {
                        "receipts": service.erasure.list_receipts(limit=limit),
                        "pending_outbox": service.erasure.list_pending_outbox(),
                    },
                )
                return

            if path.startswith("/v1/cache/"):
                if not service.config.enable_request_cache:
                    self._send_json(404, {"error": "request_cache_disabled"})
                    return
                cache_id = urllib.parse.unquote(path[len("/v1/cache/") :])
                user_id = qs.get("user_id", [""])[0].strip()
                if not cache_id or not user_id:
                    raise ValueError("cache_id and query param 'user_id' are required")
                raw = service.vault.get_cached_payload(cache_id, user_id)
                if raw is None:
                    self._send_json(404, {"error": "cache_entry_not_found"})
                    return
                self._send_json(200, {"cache_id": cache_id, "payload": json.loads(raw)})
                return

            if path.startswith("/v1/consents/"):
                user_id = urllib.parse.unquote(path[len("/v1/consents/") :])
                if not user_id:
                    raise ValueError("user_id required")
                self._send_json(200, {"consents": service.consents.list_consents(user_id)})
                return

            self._send_json(404, {"error": f"Unknown route: {path}"})

        def _handle_post(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            body = self._read_json_body()

            if path == "/v1/chat/completions":
                self._handle_llm_proxy("openai", "/v1/chat/completions", body)
                return

            if path == "/v1/messages":
                self._handle_llm_proxy("anthropic", "/v1/messages", body)
                return

            self._require_admin()

            if path == "/v1/auth/sign-user":
                user_id = body.get("user_id")
                if not isinstance(user_id, str) or not user_id.strip():
                    raise ValueError("user_id string is required")
                purpose = body.get("purpose")
                if purpose is not None and not isinstance(purpose, str):
                    raise ValueError("purpose must be a string or null")
                ttl_s = body.get("ttl_s", 3600)
                if isinstance(ttl_s, bool) or not isinstance(ttl_s, int) or ttl_s <= 0 or ttl_s > 86400:
                    raise ValueError("ttl_s must be an integer between 1 and 86400")
                tok = sign_user_token(
                    service.config.effective_user_token_secret,
                    user_id,
                    purpose=purpose,
                    ttl_s=ttl_s,
                )
                self._send_json(200, {"token": tok, "user_id": user_id, "purpose": purpose, "ttl_s": ttl_s})
                return

            if path == "/v1/consents":
                user_id = body.get("user_id")
                purpose = body.get("purpose")
                if not isinstance(user_id, str) or not isinstance(purpose, str):
                    raise ValueError("user_id and purpose strings are required")
                ttl_arg = body["ttl_days"] if "ttl_days" in body else ...
                record = service.consents.grant_consent(
                    user_id,
                    purpose,
                    allowed_processors=body.get("allowed_processors"),
                    lawful_basis=str(body.get("lawful_basis", "consent")),
                    notice_version=str(body.get("notice_version", "dpdp-notice-v1")),
                    ttl_days=ttl_arg,
                    consent_id=body.get("consent_id"),
                )
                self._send_json(201, record)
                return

            if path == "/v1/consents/revoke":
                user_id = body.get("user_id")
                if not isinstance(user_id, str) or not user_id.strip():
                    raise ValueError("user_id string is required")
                revoked = service.consents.revoke_consent(
                    user_id,
                    consent_id=body.get("consent_id"),
                    purpose=body.get("purpose"),
                )
                self._send_json(200, {"revoked_count": revoked})
                return

            if path == "/v1/erasure/retry":
                limit = body.get("limit", 50)
                if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > 500:
                    raise ValueError("limit must be an integer between 1 and 500")
                self._send_json(200, service.erasure.retry_outbox(limit=limit))
                return

            if path == "/v1/shield/mask":
                user_id = body.get("user_id", "anonymous")
                if not isinstance(user_id, str) or not user_id.strip():
                    raise ValueError("user_id must be a non-empty string")
                text = body.get("text", "")
                if not isinstance(text, str):
                    raise ValueError("text must be a string")
                reversible = body.get("reversible", True)
                if not isinstance(reversible, bool):
                    raise ValueError("reversible must be a boolean")
                res = service.vault.mask(user_id, text, reversible=reversible)
                self._send_json(
                    200,
                    {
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
                    },
                )
                return

            if path == "/v1/shield/unmask":
                user_id = body.get("user_id")
                if not isinstance(user_id, str) or not user_id.strip():
                    raise ValueError("user_id string is required")
                text = body.get("text", "")
                if not isinstance(text, str):
                    raise ValueError("text must be a string")
                self._send_json(200, {"unmasked_text": service.vault.unmask(user_id, text)})
                return

            self._send_json(404, {"error": f"Unknown route: {path}"})

        def _handle_delete(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            qs = urllib.parse.parse_qs(parsed.query)
            self._require_admin()
            if path.startswith("/v1/users/"):
                user_id = urllib.parse.unquote(path[len("/v1/users/") :])
                if not user_id:
                    raise ValueError("user_id required")
                reason = qs.get("reason", ["data_principal_erasure_request"])[0]
                receipt = service.erase_user(user_id, reason=reason)
                status = 200 if receipt.get("complete", False) else 202
                self._send_json(status, receipt)
                return
            self._send_json(404, {"error": f"Unknown route: {path}"})

        def _handle_llm_proxy(
            self, provider: str, upstream_path: str, body: dict[str, Any]
        ) -> None:
            # Explicit rejection of streaming requests (prevents SSE 502s and partial leaks).
            if body.get("stream") is True:
                self._send_json(
                    400,
                    {
                        "error": "streaming_not_supported",
                        "detail": "Set stream=false when routing through DPDP Shield.",
                    },
                )
                return
            if "stream" in body and not isinstance(body["stream"], bool):
                raise ValueError("'stream' field must be a boolean")

            user_id, purpose = self._resolve_user_and_purpose()
            consent_id = self.headers.get("X-DPDP-Consent-Id") or None
            reversible = self._parse_bool_header("X-DPDP-Reversible", True)
            unmask_resp = self._parse_bool_header(
                "X-DPDP-Unmask-Response", service.config.unmask_response_default
            )
            timeout_s = self._parse_timeout_header()

            sanitized, meta = service.prepare_llm_request(
                provider=provider,
                payload=body,
                user_id=user_id,
                purpose=purpose,
                consent_id=consent_id,
                reversible=reversible,
            )

            shield_headers = {
                "X-DPDP-Request-Id": meta["request_id"],
                "X-DPDP-Masked-Count": str(meta["total_masked"]),
                "X-DPDP-Audit-Seq": str(meta["audit_seq"]),
            }

            # Mock mode is strictly server-configured (`X-DPDP-Mock` header is ignored).
            if service.config.use_mock_upstream:
                upstream_status = 200
                upstream_resp = service.mock_llm_response(provider, sanitized)
            else:
                allow = (
                    _OPENAI_FORWARD_HEADERS
                    if provider == "openai"
                    else _ANTHROPIC_FORWARD_HEADERS
                )
                fwd_headers = {
                    h: self.headers[h] for h in allow if self.headers.get(h) is not None
                }
                base_url = (
                    service.config.upstream_openai_url
                    if provider == "openai"
                    else service.config.upstream_anthropic_url
                )
                try:
                    upstream_status, upstream_resp = pool.post_json(
                        base_url,
                        upstream_path,
                        sanitized,
                        fwd_headers,
                        timeout_s,
                    )
                except Exception as exc:
                    self._send_json(
                        502,
                        {"error": "upstream_error", "detail": str(exc)},
                        extra_headers=shield_headers,
                    )
                    return

            if upstream_status == 200 and reversible and unmask_resp:
                upstream_resp = service.finalize_llm_response(
                    provider=provider, response=upstream_resp, user_id=user_id, unmask=True
                )

            self._send_json(upstream_status, upstream_resp, extra_headers=shield_headers)

    return ShieldRequestHandler


def create_server(config: ShieldConfig | None = None) -> tuple[BoundedThreadingHTTPServer, ShieldService]:
    """Create a bounded-concurrency ThreadingHTTPServer bound to `(config.host, config.port)`."""
    cfg = config if config is not None else ShieldConfig.from_env(server_mode=True)
    service = ShieldService(cfg)
    pool = UpstreamConnectionPool()
    handler = _make_handler(service, pool)
    server = BoundedThreadingHTTPServer((cfg.host, cfg.port), handler, cfg.max_concurrent_requests)
    server._dpdp_pool = pool  # type: ignore[attr-defined]
    return server, service


def run_server(config: ShieldConfig | None = None) -> None:
    """Start the DPDP Shield proxy server until interrupted."""
    server, service = create_server(config)
    pool: UpstreamConnectionPool = server._dpdp_pool  # type: ignore[attr-defined]
    host, port = server.server_address[:2]
    print(f"DPDP Shield listening on http://{host}:{port} (mock={service.config.use_mock_upstream})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        pool.close_all()
        server.server_close()
        service.close()
