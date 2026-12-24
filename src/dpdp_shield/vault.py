"""Encrypted per-user PII tokenization vault with crypto-shredding.

Supports reversible masking (`<PAN_A1B2C3D4>`) with strict cross-user isolation:
- Each Data Principal gets a unique 256-bit DEK wrapped by the service master key.
- Same PII value for the same user maps deterministically to the same placeholder
  (so multi-turn LLM chats stay coherent without leaking raw data).
- On erasure, both ciphertext rows AND the per-user DEK are destroyed, and
  `PRAGMA secure_delete = ON` zeroes freed SQLite pages.
- Uses `AES-256-GCM` when `cryptography` is installed, else a pure-stdlib
  Encrypt-then-MAC `HMAC-SHA256-CTR-ETM` cipher (zero external dependencies).
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import time
from collections import OrderedDict
from dataclasses import dataclass

from .db import ShieldDatabase
from .detector import PIIDetector, PIIMatch, mask_text

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM
except ImportError:  # pragma: no cover - optional extra
    _AESGCM = None

_TOKEN_RE = re.compile(
    r"<(AADHAAR|PAN|PHONE|UPI_ID|BANK_ACCOUNT|IFSC|CARD)_([0-9A-F]{32})>"
)


class TokenCollisionError(RuntimeError):
    """Raised if two distinct PII values ever map to the same vault token."""

_VAULT_SCHEMA = """
CREATE TABLE IF NOT EXISTS user_keys (
    user_hash   TEXT PRIMARY KEY,
    wrapped_dek BLOB,
    nonce       BLOB,
    tag         BLOB,
    algorithm   TEXT NOT NULL,
    created_at  REAL NOT NULL,
    shredded_at REAL
);

CREATE TABLE IF NOT EXISTS vault_tokens (
    user_hash    TEXT NOT NULL,
    token        TEXT NOT NULL,
    entity_type  TEXT NOT NULL,
    value_digest TEXT NOT NULL,
    ciphertext   BLOB NOT NULL,
    nonce        BLOB NOT NULL,
    tag          BLOB NOT NULL,
    algorithm    TEXT NOT NULL,
    created_at   REAL NOT NULL,
    PRIMARY KEY (user_hash, token)
);

CREATE INDEX IF NOT EXISTS idx_vault_user_digest
    ON vault_tokens (user_hash, value_digest);

CREATE TABLE IF NOT EXISTS request_cache (
    cache_id    TEXT PRIMARY KEY,
    user_hash   TEXT NOT NULL,
    purpose     TEXT NOT NULL,
    payload_enc BLOB NOT NULL,
    nonce       BLOB NOT NULL,
    tag         BLOB NOT NULL,
    algorithm   TEXT NOT NULL,
    created_at  REAL NOT NULL,
    expires_at  REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_cache_user
    ON request_cache (user_hash);
"""


def _hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 HKDF-SHA256 key derivation (pure stdlib)."""
    prk = hmac.new(salt or b"\x00" * 32, ikm, hashlib.sha256).digest()
    okm = bytearray()
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(t)
        counter += 1
    return bytes(okm[:length])


def _xor_keystream_sha256(enc_key: bytes, nonce: bytes, data: bytes) -> bytes:
    """Deterministic CTR-style keystream built on SHA-256."""
    n = len(data)
    stream = bytearray()
    counter = 0
    while len(stream) < n:
        block = hashlib.sha256(enc_key + nonce + counter.to_bytes(8, "big")).digest()
        stream.extend(block)
        counter += 1
    return bytes(a ^ b for a, b in zip(data, stream))


def _aead_encrypt(key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes, bytes, str]:
    """Return `(ciphertext, nonce, tag, algorithm)`."""
    if _AESGCM is not None:
        nonce = secrets.token_bytes(12)
        ct_and_tag = _AESGCM(key).encrypt(nonce, plaintext, aad)
        return ct_and_tag[:-16], nonce, ct_and_tag[-16:], "AES-256-GCM"

    nonce = secrets.token_bytes(16)
    subkeys = _hkdf_sha256(key, nonce, b"dpdp-shield-etm-v1", 64)
    enc_key, mac_key = subkeys[:32], subkeys[32:]
    ct = _xor_keystream_sha256(enc_key, nonce, plaintext)
    mac_input = nonce + len(aad).to_bytes(4, "big") + aad + ct
    tag = hmac.new(mac_key, mac_input, hashlib.sha256).digest()
    return ct, nonce, tag, "HMAC-SHA256-CTR-ETM"


def _aead_decrypt(
    key: bytes, ciphertext: bytes, nonce: bytes, tag: bytes, aad: bytes, algorithm: str
) -> bytes:
    """Verify integrity and decrypt. Raises `ValueError` on tampering."""
    if algorithm == "AES-256-GCM":
        if _AESGCM is None:
            raise RuntimeError("AES-256-GCM ciphertext requires the 'cryptography' extra")
        return _AESGCM(key).decrypt(nonce, ciphertext + tag, aad)

    if algorithm == "HMAC-SHA256-CTR-ETM":
        subkeys = _hkdf_sha256(key, nonce, b"dpdp-shield-etm-v1", 64)
        enc_key, mac_key = subkeys[:32], subkeys[32:]
        mac_input = nonce + len(aad).to_bytes(4, "big") + aad + ciphertext
        expected = hmac.new(mac_key, mac_input, hashlib.sha256).digest()
        if not hmac.compare_digest(expected, tag):
            raise ValueError("Vault authentication tag mismatch")
        return _xor_keystream_sha256(enc_key, nonce, ciphertext)

    raise ValueError(f"Unsupported cipher algorithm: {algorithm}")


def hash_user_id(master_key: bytes, user_id: str) -> str:
    """Pseudonymize a Data Principal ID using keyed HMAC-SHA256."""
    subkey = _hkdf_sha256(master_key, b"", b"dpdp-shield-user-hash-v1", 32)
    return hmac.new(subkey, user_id.encode("utf-8"), hashlib.sha256).hexdigest()


@dataclass(frozen=True, slots=True)
class MaskResult:
    """Result of masking a single text string."""

    masked_text: str
    matches: list[PIIMatch]
    token_map: dict[str, str]  # token -> entity_type
    entity_counts: dict[str, int]


class TokenVault:
    """Per-user encrypted tokenization vault with fast LRU cache and crypto-shredding."""

    def __init__(
        self,
        db: ShieldDatabase,
        master_key: bytes,
        detector: PIIDetector | None = None,
        cache_capacity: int = 2048,
    ) -> None:
        if len(master_key) < 32:
            raise ValueError("master_key must be at least 32 bytes")
        self.db = db
        self._wrap_key = _hkdf_sha256(master_key, b"", b"dpdp-shield-kek-v1", 32)
        self._master_key = master_key
        self.detector = detector or PIIDetector()
        self._cache_capacity = cache_capacity
        # LRU caches keyed by user_hash for fast O(1) eviction on erasure.
        self._dek_cache: OrderedDict[str, bytes] = OrderedDict()
        self._tok_to_val: dict[str, dict[str, str]] = {}
        self._digest_to_tok: dict[str, dict[str, str]] = {}
        self.db.execute_script(_VAULT_SCHEMA)
        self.db.verify_or_bind_master_key(master_key)

    def encrypt_service_blob(self, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes, bytes, str]:
        """Encrypt internal metadata (e.g., pending erasure outbox targets) under KEK."""
        return _aead_encrypt(self._wrap_key, plaintext, aad)

    def decrypt_service_blob(
        self, ct: bytes, nonce: bytes, tag: bytes, aad: bytes, algorithm: str
    ) -> bytes:
        """Decrypt internal metadata encrypted with `encrypt_service_blob`."""
        return _aead_decrypt(self._wrap_key, ct, nonce, tag, aad, algorithm)

    def user_hash(self, user_id: str) -> str:
        return hash_user_id(self._master_key, user_id)

    def _get_or_create_dek(self, user_hash: str) -> bytes:
        with self.db.lock:
            cached = self._dek_cache.get(user_hash)
            if cached is not None:
                self._dek_cache.move_to_end(user_hash)
                return cached

            row = self.db.conn.execute(
                "SELECT wrapped_dek, nonce, tag, algorithm, shredded_at "
                "FROM user_keys WHERE user_hash = ?",
                (user_hash,),
            ).fetchone()
            if row is not None and row["wrapped_dek"] is not None and row["shredded_at"] is None:
                dek = _aead_decrypt(
                    self._wrap_key,
                    row["wrapped_dek"],
                    row["nonce"],
                    row["tag"],
                    user_hash.encode("ascii"),
                    row["algorithm"],
                )
            else:
                dek = secrets.token_bytes(32)
                ct, nonce, tag, alg = _aead_encrypt(
                    self._wrap_key, dek, user_hash.encode("ascii")
                )
                now = time.time()
                self.db.conn.execute(
                    """
                    INSERT INTO user_keys (user_hash, wrapped_dek, nonce, tag, algorithm, created_at, shredded_at)
                    VALUES (?, ?, ?, ?, ?, ?, NULL)
                    ON CONFLICT(user_hash) DO UPDATE SET
                        wrapped_dek = excluded.wrapped_dek,
                        nonce = excluded.nonce,
                        tag = excluded.tag,
                        algorithm = excluded.algorithm,
                        created_at = excluded.created_at,
                        shredded_at = NULL
                    """,
                    (user_hash, ct, nonce, tag, alg, now),
                )

            self._dek_cache[user_hash] = dek
            self._dek_cache.move_to_end(user_hash)
            while len(self._dek_cache) > self._cache_capacity:
                evicted, _ = self._dek_cache.popitem(last=False)
                self._tok_to_val.pop(evicted, None)
                self._digest_to_tok.pop(evicted, None)
            return dek

    def _get_dek_if_exists(self, user_hash: str) -> bytes | None:
        with self.db.lock:
            cached = self._dek_cache.get(user_hash)
            if cached is not None:
                return cached
            row = self.db.conn.execute(
                "SELECT wrapped_dek, nonce, tag, algorithm, shredded_at "
                "FROM user_keys WHERE user_hash = ?",
                (user_hash,),
            ).fetchone()
            if row is None or row["wrapped_dek"] is None or row["shredded_at"] is not None:
                return None
            dek = _aead_decrypt(
                self._wrap_key,
                row["wrapped_dek"],
                row["nonce"],
                row["tag"],
                user_hash.encode("ascii"),
                row["algorithm"],
            )
            self._dek_cache[user_hash] = dek
            return dek

    def tokenize(self, user_id: str, entity_type: str, raw_value: str) -> str:
        """Store `raw_value` encrypted under `user_id`'s DEK and return its placeholder."""
        u_hash = self.user_hash(user_id)
        dek = self._get_or_create_dek(u_hash)
        canonical = f"{entity_type}:{raw_value.strip()}"
        digest = hmac.new(dek, canonical.encode("utf-8"), hashlib.sha256).hexdigest()

        with self.db.lock:
            u_dig = self._digest_to_tok.setdefault(u_hash, {})
            existing_tok = u_dig.get(digest)
            if existing_tok is not None:
                return existing_tok

            row = self.db.conn.execute(
                "SELECT token FROM vault_tokens WHERE user_hash = ? AND value_digest = ?",
                (u_hash, digest),
            ).fetchone()
            if row is not None:
                token = row["token"]
                u_dig[digest] = token
                self._tok_to_val.setdefault(u_hash, {})[token] = raw_value
                return token

            short_hex = digest[:32].upper()  # 128-bit token space (birthday bound ~2^64)
            token = f"<{entity_type}_{short_hex}>"
            existing_by_tok = self.db.conn.execute(
                "SELECT value_digest FROM vault_tokens WHERE user_hash = ? AND token = ?",
                (u_hash, token),
            ).fetchone()
            if existing_by_tok is not None:
                if existing_by_tok["value_digest"] != digest:
                    raise TokenCollisionError(
                        f"Vault token collision detected for {token} under user {u_hash[:8]}..."
                    )
                u_dig[digest] = token
                self._tok_to_val.setdefault(u_hash, {})[token] = raw_value
                return token

            aad = f"{u_hash}:{token}".encode("ascii")
            ct, nonce, tag, alg = _aead_encrypt(dek, raw_value.encode("utf-8"), aad)
            self.db.conn.execute(
                """
                INSERT INTO vault_tokens
                    (user_hash, token, entity_type, value_digest, ciphertext, nonce, tag, algorithm, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (u_hash, token, entity_type, digest, ct, nonce, tag, alg, time.time()),
            )
            u_dig[digest] = token
            self._tok_to_val.setdefault(u_hash, {})[token] = raw_value
            return token

    def mask(
        self,
        user_id: str,
        text: str,
        reversible: bool = True,
    ) -> MaskResult:
        """Detect PII in `text` and replace with reversible tokens or static tags."""
        matches = self.detector.detect(text)
        if not matches:
            return MaskResult(text, [], {}, {})

        token_map: dict[str, str] = {}
        counts: dict[str, int] = {}

        def _replace(m: PIIMatch) -> str:
            counts[m.entity_type] = counts.get(m.entity_type, 0) + 1
            if reversible:
                tok = self.tokenize(user_id, m.entity_type, m.value)
                token_map[tok] = m.entity_type
                return tok
            return f"[{m.entity_type}]"

        masked = mask_text(text, matches, replacement_fn=_replace)
        return MaskResult(masked, matches, token_map, counts)

    def unmask(self, user_id: str, text: str) -> str:
        """Restore placeholders in `text` that belong to `user_id`."""
        if "<" not in text:
            return text
        u_hash = self.user_hash(user_id)
        dek = self._get_dek_if_exists(u_hash)
        if dek is None:
            return text

        def _sub(match: re.Match[str]) -> str:
            token = match.group(0)
            with self.db.lock:
                cached = self._tok_to_val.get(u_hash, {}).get(token)
                if cached is not None:
                    return cached
                row = self.db.conn.execute(
                    "SELECT ciphertext, nonce, tag, algorithm "
                    "FROM vault_tokens WHERE user_hash = ? AND token = ?",
                    (u_hash, token),
                ).fetchone()
                if row is None:
                    return token
                aad = f"{u_hash}:{token}".encode("ascii")
                val = _aead_decrypt(
                    dek, row["ciphertext"], row["nonce"], row["tag"], aad, row["algorithm"]
                ).decode("utf-8")
                self._tok_to_val.setdefault(u_hash, {})[token] = val
                return val

        return _TOKEN_RE.sub(_sub, text)

    def cache_payload(
        self, cache_id: str, user_id: str, purpose: str, payload_json: str, ttl_s: int = 3600
    ) -> None:
        """Encrypt and cache a request/response payload for `user_id`."""
        u_hash = self.user_hash(user_id)
        dek = self._get_or_create_dek(u_hash)
        aad = f"{u_hash}:{cache_id}".encode("utf-8")
        ct, nonce, tag, alg = _aead_encrypt(dek, payload_json.encode("utf-8"), aad)
        now = time.time()
        with self.db.lock:
            self.db.conn.execute(
                """
                INSERT OR REPLACE INTO request_cache
                    (cache_id, user_hash, purpose, payload_enc, nonce, tag, algorithm, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (cache_id, u_hash, purpose, ct, nonce, tag, alg, now, now + ttl_s),
            )

    def get_cached_payload(self, cache_id: str, user_id: str) -> str | None:
        """Decrypt and return a non-expired cached payload for `user_id`, or `None`."""
        u_hash = self.user_hash(user_id)
        dek = self._get_dek_if_exists(u_hash)
        if dek is None:
            return None
        with self.db.lock:
            row = self.db.conn.execute(
                "SELECT payload_enc, nonce, tag, algorithm, expires_at "
                "FROM request_cache WHERE cache_id = ? AND user_hash = ?",
                (cache_id, u_hash),
            ).fetchone()
        if row is None or row["expires_at"] <= time.time():
            return None
        aad = f"{u_hash}:{cache_id}".encode("utf-8")
        return _aead_decrypt(
            dek, row["payload_enc"], row["nonce"], row["tag"], aad, row["algorithm"]
        ).decode("utf-8")

    def count_user_artifacts(self, user_id: str) -> dict[str, int]:
        """Count stored encrypted vault tokens, cache rows, and key presence for `user_id`."""
        u_hash = self.user_hash(user_id)
        with self.db.lock:
            tok_count = self.db.conn.execute(
                "SELECT COUNT(*) FROM vault_tokens WHERE user_hash = ?", (u_hash,)
            ).fetchone()[0]
            cache_count = self.db.conn.execute(
                "SELECT COUNT(*) FROM request_cache WHERE user_hash = ?", (u_hash,)
            ).fetchone()[0]
            key_active = self.db.conn.execute(
                "SELECT COUNT(*) FROM user_keys WHERE user_hash = ? AND shredded_at IS NULL",
                (u_hash,),
            ).fetchone()[0]
        return {
            "vault_tokens": int(tok_count),
            "cached_payloads": int(cache_count),
            "active_keys": int(key_active),
        }

    def shred_user(self, user_id: str) -> dict[str, int]:
        """Crypto-shred DEK and hard-delete every vault token and cache row for `user_id`."""
        u_hash = self.user_hash(user_id)
        now = time.time()
        with self.db.lock:
            self._dek_cache.pop(u_hash, None)
            self._tok_to_val.pop(u_hash, None)
            self._digest_to_tok.pop(u_hash, None)

            self.db.conn.execute("BEGIN IMMEDIATE;")
            try:
                cur_tok = self.db.conn.execute(
                    "DELETE FROM vault_tokens WHERE user_hash = ?", (u_hash,)
                )
                cur_cache = self.db.conn.execute(
                    "DELETE FROM request_cache WHERE user_hash = ?", (u_hash,)
                )
                cur_key = self.db.conn.execute(
                    """
                    UPDATE user_keys
                    SET wrapped_dek = NULL, nonce = NULL, tag = NULL, shredded_at = ?
                    WHERE user_hash = ? AND shredded_at IS NULL
                    """,
                    (now, u_hash),
                )
                self.db.conn.execute("COMMIT;")
            except Exception:
                self.db.conn.execute("ROLLBACK;")
                raise

        return {
            "vault_tokens_deleted": cur_tok.rowcount,
            "cached_payloads_deleted": cur_cache.rowcount,
            "keys_shredded": cur_key.rowcount,
        }

    def purge_expired_cache(self) -> int:
        """Delete expired encrypted request cache entries."""
        with self.db.lock:
            cur = self.db.conn.execute(
                "DELETE FROM request_cache WHERE expires_at <= ?", (time.time(),)
            )
            return cur.rowcount
