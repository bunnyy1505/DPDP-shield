"""Environment-driven configuration for DPDP Shield."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True, slots=True)
class ShieldConfig:
    """Immutable runtime configuration loaded from environment variables."""

    db_path: Path = Path("data/dpdp_shield.db")
    master_key: bytes = field(default_factory=lambda: _load_or_generate_key())
    host: str = "127.0.0.1"
    port: int = 8080
    upstream_openai_url: str = "https://api.openai.com"
    upstream_anthropic_url: str = "https://api.anthropic.com"
    upstream_timeout_s: float = 60.0
    use_mock_upstream: bool = False
    require_consent: bool = True
    mask_in_response_default: bool = False
    default_retention_days: int = 30
    request_cache_ttl_s: int = 3600
    max_body_bytes: int = 4 * 1024 * 1024  # 4 MiB
    min_confidence: float = 0.55

    @classmethod
    def from_env(cls) -> ShieldConfig:
        raw_db = os.environ.get("DPDP_DB_PATH", "data/dpdp_shield.db")
        return cls(
            db_path=Path(raw_db),
            master_key=_load_or_generate_key(),
            host=os.environ.get("DPDP_HOST", "127.0.0.1"),
            port=int(os.environ.get("DPDP_PORT", "8080")),
            upstream_openai_url=os.environ.get(
                "DPDP_UPSTREAM_OPENAI_URL", "https://api.openai.com"
            ).rstrip("/"),
            upstream_anthropic_url=os.environ.get(
                "DPDP_UPSTREAM_ANTHROPIC_URL", "https://api.anthropic.com"
            ).rstrip("/"),
            upstream_timeout_s=float(os.environ.get("DPDP_UPSTREAM_TIMEOUT_S", "60.0")),
            use_mock_upstream=os.environ.get("DPDP_MOCK_UPSTREAM", "0").lower()
            in {"1", "true", "yes"},
            require_consent=os.environ.get("DPDP_REQUIRE_CONSENT", "1").lower()
            not in {"0", "false", "no"},
            default_retention_days=int(os.environ.get("DPDP_RETENTION_DAYS", "30")),
            request_cache_ttl_s=int(os.environ.get("DPDP_CACHE_TTL_S", "3600")),
            min_confidence=float(os.environ.get("DPDP_MIN_CONFIDENCE", "0.55")),
        )


def _load_or_generate_key() -> bytes:
    env_key = os.environ.get("DPDP_MASTER_KEY")
    if env_key:
        try:
            key = bytes.fromhex(env_key.strip())
            if len(key) >= 32:
                return key[:32]
        except ValueError:
            pass
        # Derive deterministic 32-byte key from passphrase if not hex.
        import hashlib

        return hashlib.sha256(env_key.encode("utf-8")).digest()
    return secrets.token_bytes(32)
