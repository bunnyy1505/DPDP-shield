"""Zero-dependency HTTP LLM proxy server for DPDP Shield.

Drop-in endpoints:
- POST /v1/chat/completions   (OpenAI & compatible: vLLM, Ollama, Groq, OpenRouter)
- POST /v1/messages           (Anthropic Claude)
- POST /v1/shield/mask        (Standalone mask preview)
- POST /v1/shield/unmask      (Standalone user-scoped unmask)
- POST /v1/consents           (Grant purpose-scoped consent)
- GET  /v1/consents/{user_id} (List consents for user)
- POST /v1/consents/revoke    (Withdraw consent)
- GET  /v1/audit              (List tamper-evident audit entries)
- GET  /v1/audit/verify       (Verify SHA-256 hash chain integrity)
- DELETE /v1/users/{user_id}  (One-call Data Principal erasure)
- GET  /v1/erasure/receipts   (List signed, PII-free erasure receipts)
- GET  /v1/metrics            (Runtime latency & masking counters)
- GET  /health                (Health check)
"""

from __future__ import annotations

import http.client
import json
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .config import ShieldConfig
from .service import ConsentError, ShieldService

# Headers allowed upstream — notice X-DPDP-* headers are intentionally NEVER forwarded!
_OPENAI_FORWARD_HEADERS = ("authorization", "openai-organization", "openai-project")
_ANTHROPIC_FORWARD_HEADERS = ("x-api-key", "anthropic-version", "anthropic-beta", "authorization")


def _forward_json_post(
    base_url: str,
    path: str,
    payload: dict[str, Any],
    headers: dict[str, str],
    timeout_s: float,
) -> tuple[int, dict[str, Any]]:
    parsed = urllib.parse.urlparse(base_url)
    full_path = f"{parsed.path.rstrip('/')}{path}"
    conn_cls = (
        http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    )
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    conn = conn_cls(parsed.hostname or "localhost", port, timeout=timeout_s)
    try:
        body = json.dumps(payload).encode("utf-8")
        req_headers = {
            "Content-Type": "application/json",
            "Content-Length": str(len(body)),
            "Accept": "application/json",
        }
        req_headers.update(headers)
        conn.request("POST", full_path, body=body, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read()
        data = json.loads(raw.decode("utf-8")) if raw else {}
        return resp.status, data
    finally:
        conn.close()


def _make_handler(service: ShieldService) -> type[BaseHTTPRequestHandler]:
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

        def _read_json_body(self) -> dict[str, Any] | None:
            raw_len = self.headers.get("Content-Length")
            if not raw_len:
                return {}
            try:
                length = int(raw_len)
            except ValueError:
                self._send_json(400, {"error": "Invalid Content-Length header"})
                return None
            if length < 0 or length > service.config.max_body_bytes:
                self._send_json(413, {"error": "Request body exceeds max_body_bytes"})
                return None
            raw = self.rfile.read(length)
            if not raw:
                return {}
            try:
                data = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(400, {"error": "Invalid JSON body"})
                return None
            if not isinstance(data, dict):
                self._send_json(400, {"error": "JSON body must be an object"})
                return None
            return data

        def _parse_bool_header(self, name: str, default: bool) -> bool:
            val = self.headers.get(name)
            if val is None:
                return default
            return val.strip().lower() in {"1", "true", "yes"}

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            qs = urllib.parse.parse_qs(parsed.query)

            if path == "/health":
                self._send_json(200, {"status": "ok", "service": "dpdp-shield"})
                return

            if path == "/v1/metrics":
                self._send_json(200, service.metrics_snapshot())
                return

            if path == "/v1/audit":
                limit = min(int(qs.get("limit", ["100"])[0]), 1000)
                user_id = qs.get("user_id", [None])[0]
                self._send_json(
                    200, {"entries": service.audit.list_entries(limit=limit, user_id=user_id)}
                )
                return

            if path == "/v1/audit/verify":
                ok, checked, broken_seq = service.audit.verify_chain()
                self._send_json(
                    200, {"valid": ok, "entries_checked": checked, "broken_seq": broken_seq}
                )
                return

            if path == "/v1/erasure/receipts":
                limit = min(int(qs.get("limit", ["50"])[0]), 500)
                self._send_json(200, {"receipts": service.erasure.list_receipts(limit=limit)})
                return

            if path.startswith("/v1/consents/"):
                user_id = urllib.parse.unquote(path[len("/v1/consents/") :])
                if not user_id:
                    self._send_json(400, {"error": "user_id required"})
                    return
                self._send_json(200, {"consents": service.consents.list_consents(user_id)})
                return

            self._send_json(404, {"error": f"Unknown route: {path}"})

        def do_POST(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            body = self._read_json_body()
            if body is None:
                return

            if path == "/v1/consents":
                user_id = body.get("user_id")
                purpose = body.get("purpose")
                if not user_id or not purpose:
                    self._send_json(400, {"error": "user_id and purpose are required"})
                    return
                record = service.consents.grant_consent(
                    str(user_id),
                    str(purpose),
                    lawful_basis=str(body.get("lawful_basis", "consent")),
                    notice_version=str(body.get("notice_version", "dpdp-notice-v1")),
                    allowed_processors=body.get("allowed_processors"),
                    ttl_days=body.get("ttl_days", 365),
                    consent_id=body.get("consent_id"),
                )
                self._send_json(201, record)
                return

            if path == "/v1/consents/revoke":
                user_id = body.get("user_id")
                if not user_id:
                    self._send_json(400, {"error": "user_id is required"})
                    return
                revoked = service.consents.revoke_consent(
                    str(user_id),
                    consent_id=body.get("consent_id"),
                    purpose=body.get("purpose"),
                )
                self._send_json(200, {"revoked_count": revoked})
                return

            if path == "/v1/shield/mask":
                user_id = str(body.get("user_id", self.headers.get("X-DPDP-User-Id", "anonymous")))
                text = body.get("text", "")
                reversible = bool(body.get("reversible", True))
                res = service.vault.mask(user_id, str(text), reversible=reversible)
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
                user_id = str(body.get("user_id", self.headers.get("X-DPDP-User-Id", "")))
                if not user_id:
                    self._send_json(400, {"error": "user_id is required"})
                    return
                text = str(body.get("text", ""))
                self._send_json(200, {"unmasked_text": service.vault.unmask(user_id, text)})
                return

            if path == "/v1/chat/completions":
                self._handle_llm_proxy("openai", "/v1/chat/completions", body)
                return

            if path == "/v1/messages":
                self._handle_llm_proxy("anthropic", "/v1/messages", body)
                return

            self._send_json(404, {"error": f"Unknown route: {path}"})

        def do_DELETE(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            qs = urllib.parse.parse_qs(parsed.query)
            if path.startswith("/v1/users/"):
                user_id = urllib.parse.unquote(path[len("/v1/users/") :])
                if not user_id:
                    self._send_json(400, {"error": "user_id required"})
                    return
                reason = qs.get("reason", ["data_principal_erasure_request"])[0]
                receipt = service.erase_user(user_id, reason=reason)
                self._send_json(200, receipt)
                return
            self._send_json(404, {"error": f"Unknown route: {path}"})

        def _handle_llm_proxy(
            self, provider: str, upstream_path: str, body: dict[str, Any]
        ) -> None:
            user_id = self.headers.get("X-DPDP-User-Id", "").strip()
            purpose = self.headers.get("X-DPDP-Purpose", "").strip()
            consent_id = self.headers.get("X-DPDP-Consent-Id") or None
            reversible = self._parse_bool_header("X-DPDP-Reversible", True)
            unmask_resp = self._parse_bool_header("X-DPDP-Unmask-Response", True)
            use_mock = self._parse_bool_header("X-DPDP-Mock", service.config.use_mock_upstream)

            if not user_id or not purpose:
                self._send_json(
                    400,
                    {
                        "error": "Headers 'X-DPDP-User-Id' and 'X-DPDP-Purpose' are required for DPDP compliance."
                    },
                )
                return

            try:
                sanitized, meta = service.prepare_llm_request(
                    provider=provider,
                    payload=body,
                    user_id=user_id,
                    purpose=purpose,
                    consent_id=consent_id,
                    reversible=reversible,
                )
            except ConsentError as exc:
                self._send_json(
                    403,
                    {
                        "error": "consent_required",
                        "reason": exc.reason,
                        "purpose": exc.purpose,
                        "provider": provider,
                    },
                )
                return

            shield_headers = {
                "X-DPDP-Request-Id": meta["request_id"],
                "X-DPDP-Masked-Count": str(meta["total_masked"]),
                "X-DPDP-Overhead-Ms": str(meta["shield_overhead_ms"]),
                "X-DPDP-Audit-Seq": str(meta["audit_seq"]),
            }

            if use_mock:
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
                    upstream_status, upstream_resp = _forward_json_post(
                        base_url,
                        upstream_path,
                        sanitized,
                        fwd_headers,
                        service.config.upstream_timeout_s,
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


def create_server(config: ShieldConfig | None = None) -> tuple[ThreadingHTTPServer, ShieldService]:
    """Create a configured ThreadingHTTPServer bound to `(config.host, config.port)`."""
    cfg = config or ShieldConfig.from_env()
    service = ShieldService(cfg)
    handler = _make_handler(service)
    server = ThreadingHTTPServer((cfg.host, cfg.port), handler)
    server.daemon_threads = True
    return server, service


def run_server(config: ShieldConfig | None = None) -> None:
    """Start the DPDP Shield proxy server until interrupted."""
    server, service = create_server(config)
    host, port = server.server_address[:2]
    print(f"DPDP Shield listening on http://{host}:{port} (mock={service.config.use_mock_upstream})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        service.close()
