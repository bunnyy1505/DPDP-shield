"""Environment-driven configuration for DPDP Shield (fail-fast on missing keys)."""

from __future__ import annotations

import hashlib
import os
import secrets
from dataclasses import dataclass
from pathlib import Path


class ConfigurationError(RuntimeError):
    """Raised when required security configuration (e.g., master key) is missing or invalid."""


def parse_master_key(raw: str) -> bytes:
    """Parse a hex (64+ chars / 32+ bytes) or strong passphrase (16+ chars) master key."""
    cleaned = raw.strip()
    if not cleaned:
        raise ConfigurationError("DPDP_MASTER_KEY is empty.")
    try:
        key = bytes.fromhex(cleaned)
        if len(key) >= 32:
            return key[:32]
    except ValueError:
        pass
    if len(cleaned) < 16:
        raise ConfigurationError(
            "DPDP_MASTER_KEY must be at least 32 bytes (64 hex chars) or a passphrase of >= 16 characters."
        )
    return hashlib.sha256(cleaned.encode("utf-8")).digest()


def load_key_from_file(path: Path) -> bytes:
    """Load a master key from disk."""
    if not path.exists():
        raise ConfigurationError(f"Master key file not found: {path}")
    return parse_master_key(path.read_text(encoding="utf-8"))


def create_key_file(path: Path, overwrite: bool = False) -> bytes:
    """Generate a 256-bit hex master key and persist it with restrictive permissions (0600)."""
    if path.exists() and not overwrite:
        raise ConfigurationError(f"Key file already exists: {path} (use overwrite=True to replace)")
    path.parent.mkdir(parents=True, exist_ok=True)
    raw_hex = secrets.token_hex(32)
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if overwrite else os.O_EXCL)
    fd = os.open(str(path), flags, 0o600)
    try:
        os.write(fd, (raw_hex + "\n").encode("ascii"))
    finally:
        os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return bytes.fromhex(raw_hex)


def _require_master_key() -> bytes:
    """Resolve `DPDP_MASTER_KEY` or `DPDP_MASTER_KEY_FILE`; fail fast if neither is set."""
    env_key = os.environ.get("DPDP_MASTER_KEY")
    if env_key is not None and env_key.strip():
        return parse_master_key(env_key)
    key_file = os.environ.get("DPDP_MASTER_KEY_FILE")
    if key_file is not None and key_file.strip():
        return load_key_from_file(Path(key_file.strip()))
    raise ConfigurationError(
        "DPDP_MASTER_KEY (or DPDP_MASTER_KEY_FILE) must be set. "
        "Refusing to generate an ephemeral key because vault data and erasure would silently break. "
        "Generate one with: dpdp-shield init-key --out data/master.key"
    )


def _load_optional_secret(name: str) -> str | None:
    val = os.environ.get(name)
    if val is None or not val.strip():
        return None
    return val.strip()


@dataclass(frozen=True, slots=True)
class ShieldConfig:
    """Immutable runtime configuration.

    `master_key` MUST be supplied explicitly (or via `ShieldConfig.from_env()`).
    There is intentionally no silent random-key fallback.
    """

    master_key: bytes
    db_path: Path = Path("data/dpdp_shield.db")
    host: str = "127.0.0.1"
    port: int = 8080
    upstream_openai_url: str = "https://api.openai.com"
    upstream_anthropic_url: str = "https://api.anthropic.com"
    upstream_timeout_s: float = 60.0
    max_upstream_timeout_s: float = 120.0
    use_mock_upstream: bool = False
    require_consent: bool = True
    unmask_response_default: bool = True
    default_consent_ttl_days: int = 365
    enable_request_cache: bool = False
    request_cache_ttl_s: int = 3600
    cache_purge_interval_s: float = 60.0
    max_body_bytes: int = 4 * 1024 * 1024  # 4 MiB
    max_concurrent_requests: int = 64
    min_confidence: float = 0.55
    admin_token: str | None = None
    user_token_secret: bytes | None = None
    require_admin_auth: bool = False
    require_signed_user_token: bool = False
    audit_anchor_path: Path | None = None
    allow_wildcard_consent: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.master_key, (bytes, bytearray)) or len(self.master_key) < 32:
            raise ConfigurationError("master_key must be at least 32 bytes")
        if self.max_concurrent_requests < 1:
            raise ConfigurationError("max_concurrent_requests must be >= 1")
        if self.upstream_timeout_s <= 0 or self.max_upstream_timeout_s < self.upstream_timeout_s:
            raise ConfigurationError("Invalid upstream timeout configuration")

    @property
    def effective_user_token_secret(self) -> bytes:
        if self.user_token_secret is not None:
            return self.user_token_secret
        return hashlib.sha256(b"dpdp-shield-user-token-v1:" + self.master_key).digest()

    @classmethod
    def from_env(cls, *, server_mode: bool = False) -> ShieldConfig:
        master_key = _require_master_key()
        raw_db = os.environ.get("DPDP_DB_PATH", "data/dpdp_shield.db")
        db_path = Path(raw_db)
        admin_token = _load_optional_secret("DPDP_ADMIN_TOKEN")
        raw_user_secret = _load_optional_secret("DPDP_USER_TOKEN_SECRET")
        user_token_secret = parse_master_key(raw_user_secret) if raw_user_secret else None

        allow_unauth = os.environ.get("DPDP_ALLOW_UNAUTHENTICATED", "0").lower() in {
            "1", "true", "yes"
        }
        require_admin = server_mode and not allow_unauth
        require_signed_user = (
            os.environ.get("DPDP_REQUIRE_SIGNED_USER_TOKEN", "1" if server_mode else "0").lower()
            not in {"0", "false", "no"}
        ) and not allow_unauth

        if require_admin and not admin_token:
            raise ConfigurationError(
                "DPDP_ADMIN_TOKEN must be set in server mode (or set DPDP_ALLOW_UNAUTHENTICATED=1 for local dev only)."
            )

        raw_anchor = _load_optional_secret("DPDP_AUDIT_ANCHOR_PATH")
        anchor_path = (
            Path(raw_anchor)
            if raw_anchor
            else (None if str(db_path) == ":memory:" else db_path.with_suffix(".audit.anchor"))
        )

        return cls(
            master_key=master_key,
            db_path=db_path,
            host=os.environ.get("DPDP_HOST", "127.0.0.1"),
            port=int(os.environ.get("DPDP_PORT", "8080")),
            upstream_openai_url=os.environ.get(
                "DPDP_UPSTREAM_OPENAI_URL", "https://api.openai.com"
            ).rstrip("/"),
            upstream_anthropic_url=os.environ.get(
                "DPDP_UPSTREAM_ANTHROPIC_URL", "https://api.anthropic.com"
            ).rstrip("/"),
            upstream_timeout_s=float(os.environ.get("DPDP_UPSTREAM_TIMEOUT_S", "60.0")),
            max_upstream_timeout_s=float(os.environ.get("DPDP_MAX_UPSTREAM_TIMEOUT_S", "120.0")),
            use_mock_upstream=os.environ.get("DPDP_MOCK_UPSTREAM", "0").lower()
            in {"1", "true", "yes"},
            require_consent=os.environ.get("DPDP_REQUIRE_CONSENT", "1").lower()
            not in {"0", "false", "no"},
            unmask_response_default=os.environ.get("DPDP_UNMASK_RESPONSE_DEFAULT", "1").lower()
            not in {"0", "false", "no"},
            default_consent_ttl_days=int(os.environ.get("DPDP_DEFAULT_CONSENT_TTL_DAYS", "365")),
            enable_request_cache=os.environ.get("DPDP_ENABLE_REQUEST_CACHE", "0").lower()
            in {"1", "true", "yes"},
            request_cache_ttl_s=int(os.environ.get("DPDP_CACHE_TTL_S", "3600")),
            cache_purge_interval_s=float(os.environ.get("DPDP_CACHE_PURGE_INTERVAL_S", "60.0")),
            max_concurrent_requests=int(os.environ.get("DPDP_MAX_CONCURRENT_REQUESTS", "64")),
            min_confidence=float(os.environ.get("DPDP_MIN_CONFIDENCE", "0.55")),
            admin_token=admin_token,
            user_token_secret=user_token_secret,
            require_admin_auth=require_admin,
            require_signed_user_token=require_signed_user,
            audit_anchor_path=anchor_path,
            allow_wildcard_consent=os.environ.get("DPDP_ALLOW_WILDCARD_CONSENT", "0").lower()
            in {"1", "true", "yes"},
        )
