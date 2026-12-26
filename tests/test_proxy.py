"""End-to-end HTTP tests for the DPDP Shield LLM proxy server."""

from __future__ import annotations

import http.client
import json
import secrets
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from dpdp_shield.auth import sign_user_token
from dpdp_shield.config import ShieldConfig
from dpdp_shield.proxy import create_server
from dpdp_shield.validators import compute_verhoeff_check_digit


class TestProxyEndToEnd(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.admin_token = "test-admin-secret-token"
        cfg = ShieldConfig(
            db_path=Path(self._tmp.name) / "proxy.db",
            master_key=secrets.token_bytes(32),
            host="127.0.0.1",
            port=0,  # ephemeral free port
            use_mock_upstream=True,
            admin_token=self.admin_token,
            require_admin_auth=True,
            require_signed_user_token=True,
            audit_anchor_path=Path(self._tmp.name) / "proxy.audit.anchor",
        )
        self.cfg = cfg
        self.admin_hdrs = {"Authorization": f"Bearer {self.admin_token}"}
        self.user_tok = sign_user_token(
            cfg.effective_user_token_secret, "user_x", purpose="kyc_check"
        )
        self.server, self.service = create_server(cfg)
        self.port = self.server.server_address[1]
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.service.close()
        self._tmp.cleanup()

    def _req(
        self, method: str, path: str, body: dict | None = None, headers: dict | None = None
    ) -> tuple[int, dict, dict[str, str]]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            data = json.dumps(body).encode("utf-8") if body is not None else b""
            hdrs = {"Content-Type": "application/json", "Content-Length": str(len(data))}
            if headers:
                hdrs.update(headers)
            conn.request(method, path, body=data if body is not None else None, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8")
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, json.loads(raw), resp_headers
        finally:
            conn.close()

    def test_full_openai_anthropic_audit_and_erasure_flow(self) -> None:
        # 0. Web dashboard is served at / and /dashboard with zero auth leakage.
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            for route in ("/", "/dashboard"):
                conn.request("GET", route)
                r = conn.getresponse()
                html = r.read().decode("utf-8")
                self.assertEqual(r.status, 200)
                self.assertIn("DPDP Shield — Console", html)
                self.assertNotIn("13 May 2027", html)
                self.assertNotIn("250 cr", html)
                self.assertNotIn(self.admin_token, html)
        finally:
            conn.close()

        # 0b. /v1/auth/sign-user requires admin auth and mints valid signed tokens.
        st, _, _ = self._req("POST", "/v1/auth/sign-user", {"user_id": "user_x"})
        self.assertEqual(st, 401)
        st, signed, _ = self._req(
            "POST",
            "/v1/auth/sign-user",
            {"user_id": "user_x", "purpose": "kyc_check", "ttl_s": 300},
            headers=self.admin_hdrs,
        )
        self.assertEqual(st, 200)
        self.assertIn(".", signed["token"])
        st, _, _ = self._req(
            "POST",
            "/v1/auth/sign-user",
            {"user_id": "user_x", "ttl_s": "bad"},
            headers=self.admin_hdrs,
        )
        self.assertEqual(st, 400)

        # 1. Health check.
        st, body, _ = self._req("GET", "/health")
        self.assertEqual(st, 200)
        self.assertEqual(body["status"], "ok")

        # 2. Missing consent -> 403.
        base = "23456789012"
        aadh = base + compute_verhoeff_check_digit(base)
        st, body, _ = self._req(
            "POST",
            "/v1/chat/completions",
            {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": f"aadhar {aadh}"}]},
            headers={"X-DPDP-User-Token": self.user_tok, "X-DPDP-Purpose": "kyc_check"},
        )
        self.assertEqual(st, 403)
        self.assertEqual(body["error"], "consent_required")

        # 3. Grant consent (requires admin auth).
        st, cns, _ = self._req(
            "POST",
            "/v1/consents",
            {"user_id": "user_x", "purpose": "kyc_check", "allowed_processors": ["openai", "anthropic"]},
            headers=self.admin_hdrs,
        )
        self.assertEqual(st, 201)
        self.assertIn("consent_id", cns)

        # 4. OpenAI proxy call with unmask=false proves raw PII NEVER hits upstream LLM.
        st, resp, hdrs = self._req(
            "POST",
            "/v1/chat/completions",
            {
                "model": "gpt-4o-mini",
                "messages": [
                    {
                        "role": "user",
                        "content": f"bhai mera aadhaar {aadh} pan ABCPE1234F upi rahul@ybl h",
                    }
                ],
            },
            headers={
                "X-DPDP-User-Token": self.user_tok,
                "X-DPDP-Purpose": "kyc_check",
                "X-DPDP-Unmask-Response": "false",
            },
        )
        self.assertEqual(st, 200)
        self.assertEqual(hdrs["x-dpdp-masked-count"], "3")
        llm_saw = resp["choices"][0]["message"]["content"]
        self.assertNotIn(aadh, llm_saw)
        self.assertNotIn("ABCPE1234F", llm_saw)
        self.assertNotIn("rahul@ybl", llm_saw)

        # 5. Anthropic proxy call with multimodal content blocks and unmask=true.
        st, resp, hdrs = self._req(
            "POST",
            "/v1/messages",
            {
                "model": "claude-sonnet-4-5",
                "system": "Support bot for bank.",
                "messages": [
                    {
                        "role": "user",
                        "content": [{"type": "text", "text": "call me on +91 98765 43210"}],
                    }
                ],
            },
            headers={"X-DPDP-User-Token": self.user_tok, "X-DPDP-Purpose": "kyc_check"},
        )
        self.assertEqual(st, 200)
        self.assertEqual(hdrs["x-dpdp-masked-count"], "1")
        self.assertIn("+91 98765 43210", resp["content"][0]["text"])

        # 6. Audit chain intact (including anchor check).
        st, audit_v, _ = self._req("GET", "/v1/audit/verify", headers=self.admin_hdrs)
        self.assertEqual(st, 200)
        self.assertTrue(audit_v["valid"])
        self.assertTrue(audit_v["anchor_checked"])
        self.assertEqual(audit_v["entries_checked"], 3)

        # 7. One-call erasure.
        st, receipt, _ = self._req("DELETE", "/v1/users/user_x", headers=self.admin_hdrs)
        self.assertEqual(st, 200)
        self.assertTrue(receipt["complete"])
        self.assertGreaterEqual(receipt["vault_tokens_deleted"], 4)
        self.assertTrue(receipt["audit_chain_intact"])

        # 8. Metrics populated.
        st, metrics, _ = self._req("GET", "/v1/metrics", headers=self.admin_hdrs)
        self.assertEqual(st, 200)
        self.assertEqual(metrics["requests_total"], 3)
        self.assertEqual(metrics["consent_blocked_total"], 1)
        self.assertEqual(metrics["erasure_total"], 1)


if __name__ == "__main__":
    unittest.main()
