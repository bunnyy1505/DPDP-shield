"""Regression tests covering every critical, high, and medium review finding."""

from __future__ import annotations

import http.client
import json
import os
import re
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from dpdp_shield.auth import sign_user_token
from dpdp_shield.config import ConfigurationError, ShieldConfig, create_key_file
from dpdp_shield.consent import ConsentAlreadyExistsError
from dpdp_shield.db import KeyMismatchError
from dpdp_shield.detector import CARD, PIIDetector
from dpdp_shield.proxy import create_server
from dpdp_shield.service import ShieldService
from dpdp_shield.validators import compute_luhn_check_digit
from dpdp_shield.vault import TokenCollisionError


class TestSecurityHardening(unittest.TestCase):
    def test_master_key_fail_fast(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(ConfigurationError):
                ShieldConfig.from_env(server_mode=False)
            with self.assertRaises(ConfigurationError):
                ShieldConfig.from_env(server_mode=True)

        # Server mode also requires DPDP_ADMIN_TOKEN unless explicitly disabled.
        with mock.patch.dict(os.environ, {"DPDP_MASTER_KEY": secrets.token_hex(32)}, clear=True):
            with self.assertRaises(ConfigurationError):
                ShieldConfig.from_env(server_mode=True)

    def test_wrong_key_refused_on_open_and_erasure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "s.db"
            key_a = secrets.token_bytes(32)
            key_b = secrets.token_bytes(32)

            svc_a = ShieldService(ShieldConfig(master_key=key_a, db_path=db_path))
            svc_a.vault.mask("alice", "PAN ABCPE1234F")
            # Wrong key fails inside erase_user even if invoked directly.
            svc_a.erasure._master_key = key_b
            with self.assertRaises(KeyMismatchError):
                svc_a.erasure.erase_user("alice")
            svc_a.close()

            # Opening existing DB with wrong key fails immediately.
            with self.assertRaises(KeyMismatchError):
                ShieldService(ShieldConfig(master_key=key_b, db_path=db_path))

    def test_128_bit_tokens_and_collision_detection(self) -> None:
        svc = ShieldService(ShieldConfig(master_key=secrets.token_bytes(32), db_path=":memory:"))
        try:
            res = svc.vault.mask("alice", "PAN ABCPE1234F")
            tok = next(iter(res.token_map))
            m = re.fullmatch(r"<PAN_([0-9A-F]{32})>", tok)
            self.assertIsNotNone(m, f"Expected 128-bit hex token, got {tok}")

            # Simulate a conflicting row with the same token but different value_digest.
            u_hash = svc.vault.user_hash("alice")
            with svc.db.lock:
                svc.db.conn.execute(
                    "UPDATE vault_tokens SET value_digest = ? WHERE user_hash = ? AND token = ?",
                    ("f" * 64, u_hash, tok),
                )
            svc.vault._digest_to_tok.clear()
            svc.vault._tok_to_val.clear()
            with self.assertRaises(TokenCollisionError):
                svc.vault.tokenize("alice", "PAN", "ABCPE1234F")
        finally:
            svc.close()

    def test_recursive_payload_masking_and_unmasking(self) -> None:
        svc = ShieldService(ShieldConfig(master_key=secrets.token_bytes(32), db_path=":memory:"))
        try:
            svc.consents.grant_consent("u1", "kyc", allowed_processors=["openai", "anthropic"])
            b64_blob = "data:image/png;base64," + ("A" * 512)
            openai_payload = {
                "model": "gpt-4o-mini",
                "user": "rahul.sharma@example.com",
                "metadata": {"upi": "amit@ybl", "note": "call +91 98765 43210"},
                "tools": [
                    {
                        "type": "function",
                        "function": {
                            "name": "verify_pan",
                            "description": "Checks PAN like ABCPE1234F",
                        },
                    }
                ],
                "messages": [
                    {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "call_1",
                                "type": "function",
                                "function": {
                                    "name": "verify_pan",
                                    "arguments": json.dumps({"pan": "ABCPE1234F", "upi": "rahul@oksbi"}),
                                },
                            }
                        ],
                    },
                    {
                        "role": "user",
                        "content": [
                            {"type": "image_url", "image_url": {"url": b64_blob}},
                            {"type": "text", "text": "check tool_use"},
                        ],
                    },
                ],
            }
            sanitized, meta = svc.prepare_llm_request(
                provider="openai", payload=openai_payload, user_id="u1", purpose="kyc"
            )
            dump = json.dumps(sanitized)
            for secret in ("ABCPE1234F", "amit@ybl", "rahul@oksbi", "+91 98765 43210", "rahul.sharma@example.com"):
                self.assertNotIn(secret, dump)
            # Base64 blob stays untouched.
            self.assertEqual(sanitized["messages"][1]["content"][0]["image_url"]["url"], b64_blob)
            # Tool call arguments remain valid JSON.
            args_dict = json.loads(sanitized["messages"][0]["tool_calls"][0]["function"]["arguments"])
            self.assertTrue(args_dict["pan"].startswith("<PAN_"))
            # Symmetric recursive unmasking restores tool call arguments!
            resp = {
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "tool_calls": sanitized["messages"][0]["tool_calls"],
                        }
                    }
                ]
            }
            restored = svc.finalize_llm_response(provider="openai", response=resp, user_id="u1")
            restored_args = json.loads(restored["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"])
            self.assertEqual(restored_args["pan"], "ABCPE1234F")
            self.assertEqual(restored_args["upi"], "rahul@oksbi")
            self.assertGreaterEqual(meta["total_masked"], 4)

            # Anthropic tool_use.input masking.
            anth_payload = {
                "model": "claude-sonnet-4-5",
                "messages": [
                    {
                        "role": "assistant",
                        "content": [
                            {"type": "tool_use", "id": "tu_1", "name": "pay", "input": {"vpa": "meera@ybl"}}
                        ],
                    }
                ],
            }
            s_anth, _ = svc.prepare_llm_request(
                provider="anthropic", payload=anth_payload, user_id="u1", purpose="kyc"
            )
            self.assertNotIn("meera@ybl", json.dumps(s_anth))
        finally:
            svc.close()

    def test_consent_defaults_and_duplicate_id(self) -> None:
        svc = ShieldService(ShieldConfig(master_key=secrets.token_bytes(32), db_path=":memory:"))
        try:
            with self.assertRaises(ValueError):
                svc.consents.grant_consent("u1", "kyc")
            with self.assertRaises(ValueError):
                svc.consents.grant_consent("u1", "kyc", allowed_processors=[])
            with self.assertRaises(ValueError):
                svc.consents.grant_consent("u1", "kyc", allowed_processors=["*"])
            with self.assertRaises(ValueError):
                svc.consents.grant_consent("u1", "kyc", allowed_processors=["openai"], ttl_days="30")  # type: ignore[arg-type]

            svc.consents.grant_consent("u1", "kyc", allowed_processors=["openai"], consent_id="c1")
            with self.assertRaises(ConsentAlreadyExistsError):
                svc.consents.grant_consent("u1", "kyc", allowed_processors=["openai"], consent_id="c1")
        finally:
            svc.close()

    def test_audit_chain_tail_truncation_detected_by_anchor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "a.db"
            anchor = Path(tmp) / "a.anchor"
            svc = ShieldService(
                ShieldConfig(
                    master_key=secrets.token_bytes(32),
                    db_path=db_path,
                    audit_anchor_path=anchor,
                )
            )
            svc.audit.log_call(user_id="u1", purpose="p", processor="openai", action="ok")
            svc.audit.log_call(user_id="u1", purpose="p", processor="openai", action="ok")
            self.assertTrue(svc.audit.verify_chain_detailed()["valid"])

            # Delete the LAST row directly (tail truncation — undetectable without anchor!).
            with svc.db.lock:
                svc.db.conn.execute("DELETE FROM audit_log WHERE seq = (SELECT MAX(seq) FROM audit_log)")
            check = svc.audit.verify_chain_detailed()
            self.assertFalse(check["valid"])
            self.assertEqual(check["reason"], "chain_truncated")
            svc.close()

    def test_proxy_auth_streaming_mock_override_errors_and_outbox(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "p.db"
            cfg = ShieldConfig(
                master_key=secrets.token_bytes(32),
                db_path=db_path,
                host="127.0.0.1",
                port=0,
                use_mock_upstream=False,
                upstream_openai_url="http://127.0.0.1:9",  # unreachable port
                upstream_timeout_s=1.0,
                admin_token="adm-123456",
                require_admin_auth=True,
                require_signed_user_token=True,
                enable_request_cache=True,
                request_cache_ttl_s=3600,
                audit_anchor_path=db_path.with_suffix(".anchor"),
            )
            server, svc = create_server(cfg)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()

            def req(method: str, path: str, body: dict | None = None, headers: dict | None = None):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    data = json.dumps(body).encode("utf-8") if body is not None else b""
                    hdrs = {"Content-Type": "application/json", "Content-Length": str(len(data))}
                    if headers:
                        hdrs.update(headers)
                    conn.request(method, path, body=data if body is not None else None, headers=hdrs)
                    r = conn.getresponse()
                    return r.status, json.loads(r.read().decode("utf-8"))
                finally:
                    conn.close()

            adm = {"Authorization": "Bearer adm-123456"}
            tok = sign_user_token(cfg.effective_user_token_secret, "u1", purpose="chat")
            try:
                # Admin routes reject unauthenticated calls.
                for m, p in [
                    ("GET", "/v1/metrics"),
                    ("GET", "/v1/audit"),
                    ("GET", "/v1/audit/verify"),
                    ("GET", "/v1/erasure/receipts"),
                    ("POST", "/v1/shield/unmask"),
                    ("DELETE", "/v1/users/u1"),
                ]:
                    st, _ = req(m, p, {} if m == "POST" else None)
                    self.assertEqual(st, 401, f"Expected 401 for {m} {p}, got {st}")

                # Unsigned X-DPDP-User-Id rejected.
                st, _ = req(
                    "POST",
                    "/v1/chat/completions",
                    {"messages": [{"role": "user", "content": "hi"}]},
                    {"X-DPDP-User-Id": "u1", "X-DPDP-Purpose": "chat"},
                )
                self.assertEqual(st, 401)

                # Streaming rejected with 400 (NOT 502).
                st, body = req(
                    "POST",
                    "/v1/chat/completions",
                    {"stream": True, "messages": [{"role": "user", "content": "hi"}]},
                    {"X-DPDP-User-Token": tok, "X-DPDP-Purpose": "chat"},
                )
                self.assertEqual(st, 400)
                self.assertEqual(body["error"], "streaming_not_supported")

                # Invalid query param returns clean 400 JSON.
                st, _ = req("GET", "/v1/audit?limit=abc", headers=adm)
                self.assertEqual(st, 400)

                # Duplicate consent returns 409; string ttl_days returns 400.
                st, _ = req(
                    "POST",
                    "/v1/consents",
                    {"user_id": "u1", "purpose": "chat", "allowed_processors": ["openai"], "consent_id": "dup1"},
                    adm,
                )
                self.assertEqual(st, 201)
                st, _ = req(
                    "POST",
                    "/v1/consents",
                    {"user_id": "u1", "purpose": "chat", "allowed_processors": ["openai"], "consent_id": "dup1"},
                    adm,
                )
                self.assertEqual(st, 409)
                st, _ = req(
                    "POST",
                    "/v1/consents",
                    {"user_id": "u1", "purpose": "chat", "allowed_processors": ["openai"], "ttl_days": "30"},
                    adm,
                )
                self.assertEqual(st, 400)

                # X-DPDP-Mock header is IGNORED (still hits unreachable upstream -> 502).
                st, body = req(
                    "POST",
                    "/v1/chat/completions",
                    {"messages": [{"role": "user", "content": "upi rahul@ybl"}]},
                    {"X-DPDP-User-Token": tok, "X-DPDP-Purpose": "chat", "X-DPDP-Mock": "true"},
                )
                self.assertEqual(st, 502)
                self.assertEqual(body["error"], "upstream_error")

                # Opt-in cache entry is readable by admin.
                entries = svc.audit.list_entries(limit=1)
                req_id = entries[0]["request_id"]
                st, cached = req("GET", f"/v1/cache/{req_id}?user_id=u1", headers=adm)
                self.assertEqual(st, 200)
                self.assertNotIn("rahul@ybl", json.dumps(cached))

                # Failing erasure hook -> 202 partial_pending + retry succeeds & wipes target_enc!
                should_fail = [True]
                def flaky_hook(uid: str):
                    if should_fail[0]:
                        raise RuntimeError("vector db down")
                    return {"deleted": True}
                svc.erasure.register_hook("vec", flaky_hook)

                st, receipt = req("DELETE", "/v1/users/u1", headers=adm)
                self.assertEqual(st, 202)
                self.assertFalse(receipt["complete"])
                self.assertEqual(receipt["status"], "partial_pending")
                self.assertEqual(receipt["pending_hooks"], ["vec"])

                # Outbox stores encrypted target, never plaintext 'u1'.
                row = svc.db.conn.execute("SELECT target_enc FROM erasure_outbox LIMIT 1").fetchone()
                self.assertIsNotNone(row["target_enc"])

                should_fail[0] = False
                st, retry = req("POST", "/v1/erasure/retry", {}, headers=adm)
                self.assertEqual(st, 200)
                self.assertEqual(retry["succeeded"], 1)
                row_after = svc.db.conn.execute("SELECT target_enc, status FROM erasure_outbox LIMIT 1").fetchone()
                self.assertIsNone(row_after["target_enc"])
                self.assertEqual(row_after["status"], "completed")
            finally:
                server.shutdown()
                server.server_close()
                svc.close()

    def test_cli_init_key_sign_user_and_wrong_key_erase(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            key_a = Path(tmp) / "a.key"
            key_b = Path(tmp) / "b.key"
            db_path = Path(tmp) / "cli.db"
            env = dict(os.environ)
            env["PYTHONPATH"] = str(Path(__file__).resolve().parent.parent / "src")

            # Missing key fails non-zero.
            env_no_key = {k: v for k, v in env.items() if k not in ("DPDP_MASTER_KEY", "DPDP_MASTER_KEY_FILE")}
            r = subprocess.run(
                [sys.executable, "-m", "dpdp_shield.cli", "erase", "u1", "--db", str(db_path)],
                env=env_no_key,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(r.returncode, 0)

            # Create two keys and write data under key_a.
            create_key_file(key_a)
            create_key_file(key_b)
            env_a = dict(env, DPDP_MASTER_KEY_FILE=str(key_a))
            env_b = dict(env, DPDP_MASTER_KEY_FILE=str(key_b))

            svc = ShieldService(
                ShieldConfig(
                    master_key=bytes.fromhex(key_a.read_text().strip()),
                    db_path=db_path,
                    audit_anchor_path=db_path.with_suffix(".audit.anchor"),
                )
            )
            svc.vault.mask("u1", "PAN ABCPE1234F")
            svc.audit.log_call(user_id="u1", purpose="kyc", processor="openai", action="ok")
            svc.close()

            # sign-user works.
            r = subprocess.run(
                [sys.executable, "-m", "dpdp_shield.cli", "sign-user", "u1", "--purpose", "kyc"],
                env=env_a,
                capture_output=True,
                text=True,
            )
            self.assertEqual(r.returncode, 0)
            self.assertIn(".", r.stdout.strip())

            # verify-audit succeeds under key_a.
            r = subprocess.run(
                [sys.executable, "-m", "dpdp_shield.cli", "verify-audit", "--db", str(db_path)],
                env=env_a,
                capture_output=True,
                text=True,
            )
            self.assertEqual(r.returncode, 0)

            # erase under wrong key_b FAILS loudly (non-zero exit)!
            r = subprocess.run(
                [sys.executable, "-m", "dpdp_shield.cli", "erase", "u1", "--db", str(db_path)],
                env=env_b,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(r.returncode, 0)

            # erase under right key_a succeeds and deletes token!
            r = subprocess.run(
                [sys.executable, "-m", "dpdp_shield.cli", "erase", "u1", "--db", str(db_path)],
                env=env_a,
                capture_output=True,
                text=True,
            )
            self.assertEqual(r.returncode, 0)
            receipt = json.loads(r.stdout)
            self.assertEqual(receipt["vault_tokens_deleted"], 1)

    def test_rupay_and_maestro_card_iin(self) -> None:
        det = PIIDetector()
        for prefix in ("607115123456789", "501812345678901", "817115123456789"):
            num = prefix + compute_luhn_check_digit(prefix)
            matches = det.detect(f"paid with {num}")
            self.assertEqual([m.entity_type for m in matches], [CARD], f"Failed for {num}")

    def test_fastapi_adapter_importable(self) -> None:
        from dpdp_shield import fastapi_app

        self.assertTrue(callable(fastapi_app.create_fastapi_app))


if __name__ == "__main__":
    unittest.main()
