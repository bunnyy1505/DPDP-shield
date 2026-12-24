"""Integration tests for encrypted vault, consent registry, audit chain, and erasure."""

from __future__ import annotations

import secrets
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from dpdp_shield.config import ShieldConfig
from dpdp_shield.service import ConsentError, ShieldService


class TestVaultConsentErasure(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "shield.db"
        self.cfg = ShieldConfig(db_path=self.db_path, master_key=secrets.token_bytes(32))
        self.svc = ShieldService(self.cfg)

    def tearDown(self) -> None:
        self.svc.close()
        self._tmp.cleanup()

    def test_deterministic_tokens_and_cross_user_isolation(self) -> None:
        r1 = self.svc.vault.mask("alice", "PAN ABCPE1234F hai")
        r2 = self.svc.vault.mask("alice", "dobara ABCPE1234F check karo")
        tok_a = next(iter(r1.token_map))
        self.assertEqual(tok_a, next(iter(r2.token_map)))
        self.assertNotIn("ABCPE1234F", r1.masked_text)

        # Bob gets a different token for the same PAN and cannot unmask Alice's token.
        r_bob = self.svc.vault.mask("bob", "PAN ABCPE1234F")
        self.assertNotEqual(tok_a, next(iter(r_bob.token_map)))
        self.assertEqual(self.svc.vault.unmask("bob", r1.masked_text), r1.masked_text)
        self.assertEqual(self.svc.vault.unmask("alice", r1.masked_text), "PAN ABCPE1234F hai")

    def test_consent_lifecycle_and_enforcement(self) -> None:
        # No consent -> blocked.
        with self.assertRaises(ConsentError):
            self.svc.prepare_llm_request(
                provider="openai",
                payload={"messages": [{"role": "user", "content": "hi"}]},
                user_id="u1",
                purpose="kyc_support",
            )

        # Grant for openai only.
        cns = self.svc.consents.grant_consent(
            "u1", "kyc_support", allowed_processors=["openai"], ttl_days=7
        )
        sanitized, meta = self.svc.prepare_llm_request(
            provider="openai",
            payload={"messages": [{"role": "user", "content": "upi amit@ybl"}]},
            user_id="u1",
            purpose="kyc_support",
        )
        self.assertEqual(meta["consent_id"], cns["consent_id"])
        self.assertNotIn("amit@ybl", sanitized["messages"][0]["content"])

        # Anthropic is NOT allowed by that consent.
        with self.assertRaises(ConsentError):
            self.svc.prepare_llm_request(
                provider="anthropic",
                payload={"messages": [{"role": "user", "content": "hi"}]},
                user_id="u1",
                purpose="kyc_support",
            )

        # Revoke -> blocked again.
        self.assertEqual(self.svc.consents.revoke_consent("u1", consent_id=cns["consent_id"]), 1)
        with self.assertRaises(ConsentError):
            self.svc.prepare_llm_request(
                provider="openai",
                payload={"messages": [{"role": "user", "content": "hi"}]},
                user_id="u1",
                purpose="kyc_support",
            )

    def test_one_call_erasure_preserves_audit_chain_integrity(self) -> None:
        hook_calls: list[str] = []
        self.svc.erasure.register_hook("vector_db", lambda uid: hook_calls.append(uid) or {"purged": 4})

        # Alice & Bob both interact with the proxy.
        self.svc.consents.grant_consent("alice", "support", allowed_processors=["openai"])
        self.svc.consents.grant_consent("bob", "support", allowed_processors=["openai"])
        s_alice, _ = self.svc.prepare_llm_request(
            provider="openai",
            payload={"messages": [{"role": "user", "content": "pan ABCPE1234F phone +91 98765 43210"}]},
            user_id="alice",
            purpose="support",
        )
        s_bob, _ = self.svc.prepare_llm_request(
            provider="openai",
            payload={"messages": [{"role": "user", "content": "upi bob@ybl"}]},
            user_id="bob",
            purpose="support",
        )

        # Before erasure: Alice has vault artifacts & audit entries.
        self.assertEqual(self.svc.vault.count_user_artifacts("alice")["vault_tokens"], 2)
        self.assertEqual(len(self.svc.audit.list_entries(user_id="alice")), 1)

        # One-call erasure of Alice.
        receipt = self.svc.erase_user("alice", reason="user_requested")
        self.assertTrue(self.svc.erasure.verify_receipt(receipt))
        self.assertEqual(receipt["vault_tokens_deleted"], 2)
        self.assertEqual(receipt["cached_payloads_deleted"], 0)
        self.assertEqual(receipt["keys_shredded"], 1)
        self.assertEqual(receipt["consents_deleted"], 1)
        self.assertEqual(receipt["audit_salts_deleted"], 1)
        self.assertEqual(receipt["audit_entries_unlinked"], 1)
        self.assertTrue(receipt["complete"])
        self.assertEqual(receipt["status"], "complete")
        self.assertTrue(receipt["sqlite_vacuumed"])
        self.assertTrue(receipt["audit_chain_intact"])
        self.assertEqual(hook_calls, ["alice"])

        # Alice is gone everywhere: unmask fails, consents gone, audit unlinked.
        self.assertEqual(self.svc.vault.count_user_artifacts("alice")["vault_tokens"], 0)
        self.assertEqual(self.svc.consents.list_consents("alice"), [])
        self.assertEqual(self.svc.audit.list_entries(user_id="alice"), [])
        self.assertEqual(
            self.svc.vault.unmask("alice", s_alice["messages"][0]["content"]),
            s_alice["messages"][0]["content"],
        )

        # Bob is completely untouched!
        self.assertEqual(self.svc.vault.count_user_artifacts("bob")["vault_tokens"], 1)
        self.assertEqual(
            self.svc.vault.unmask("bob", s_bob["messages"][0]["content"]),
            "upi bob@ybl",
        )

        # Tamper-evident hash chain still verifies 100% end-to-end!
        ok, count, broken = self.svc.audit.verify_chain()
        self.assertTrue(ok)
        self.assertEqual(count, 2)
        self.assertIsNone(broken)

        # Tampering with a receipt invalidates its HMAC signature.
        bad = dict(receipt)
        bad["vault_tokens_deleted"] = 999
        self.assertFalse(self.svc.erasure.verify_receipt(bad))


if __name__ == "__main__":
    unittest.main()
