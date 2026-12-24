"""Command-line interface for DPDP Shield."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .auth import sign_user_token
from .config import ConfigurationError, ShieldConfig, create_key_file
from .db import KeyMismatchError
from .detector import PIIDetector, mask_text
from .proxy import run_server
from .service import ShieldService


def _cmd_init_key(args: argparse.Namespace) -> int:
    out_path = Path(args.out)
    create_key_file(out_path, overwrite=bool(args.force))
    print(f"Created 256-bit master key at {out_path} (mode 0600).")
    return 0


def _cmd_sign_user(args: argparse.Namespace) -> int:
    cfg = ShieldConfig.from_env(server_mode=False)
    tok = sign_user_token(
        cfg.effective_user_token_secret,
        args.user_id,
        purpose=args.purpose,
        ttl_s=args.ttl_s,
    )
    print(tok)
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    base = ShieldConfig.from_env(server_mode=True)
    db_path = Path(args.db) if args.db else base.db_path
    anchor_path = (
        Path(args.anchor)
        if args.anchor
        else (None if str(db_path) == ":memory:" else db_path.with_suffix(".audit.anchor"))
    )
    cfg = ShieldConfig(
        master_key=base.master_key,
        db_path=db_path,
        host=args.host or base.host,
        port=args.port if args.port is not None else base.port,
        upstream_openai_url=args.openai_url or base.upstream_openai_url,
        upstream_anthropic_url=args.anthropic_url or base.upstream_anthropic_url,
        upstream_timeout_s=base.upstream_timeout_s,
        max_upstream_timeout_s=base.max_upstream_timeout_s,
        use_mock_upstream=True if args.mock else base.use_mock_upstream,
        require_consent=False if args.no_consent else base.require_consent,
        unmask_response_default=base.unmask_response_default,
        default_consent_ttl_days=base.default_consent_ttl_days,
        enable_request_cache=base.enable_request_cache,
        request_cache_ttl_s=base.request_cache_ttl_s,
        cache_purge_interval_s=base.cache_purge_interval_s,
        max_concurrent_requests=base.max_concurrent_requests,
        min_confidence=args.min_confidence if args.min_confidence is not None else base.min_confidence,
        admin_token=base.admin_token,
        user_token_secret=base.user_token_secret,
        require_admin_auth=base.require_admin_auth,
        require_signed_user_token=base.require_signed_user_token,
        audit_anchor_path=anchor_path,
        allow_wildcard_consent=base.allow_wildcard_consent,
    )
    run_server(cfg)
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    text = args.text if args.text is not None else sys.stdin.read()
    detector = PIIDetector(min_confidence=args.min_confidence)
    matches = detector.detect(text)
    masked = mask_text(text, matches)
    payload = {
        "masked_text": masked,
        "count": len(matches),
        "matches": [
            {
                "entity_type": m.entity_type,
                "start": m.start,
                "end": m.end,
                "confidence": m.confidence,
                "validator": m.validator,
            }
            for m in matches
        ],
    }
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    return 0


def _open_service_for_cli(db_override: str | None) -> ShieldService:
    base = ShieldConfig.from_env(server_mode=False)
    if db_override:
        db_path = Path(db_override)
        anchor = None if str(db_path) == ":memory:" else db_path.with_suffix(".audit.anchor")
        cfg = ShieldConfig(
            master_key=base.master_key,
            db_path=db_path,
            audit_anchor_path=anchor,
        )
    else:
        cfg = base
    return ShieldService(cfg)


def _cmd_erase(args: argparse.Namespace) -> int:
    service = _open_service_for_cli(args.db)
    try:
        receipt = service.erase_user(args.user_id, reason=args.reason)
        print(json.dumps(receipt, indent=2))
        return 0 if receipt.get("complete", False) else 3
    finally:
        service.close()


def _cmd_verify_audit(args: argparse.Namespace) -> int:
    service = _open_service_for_cli(args.db)
    try:
        res = service.audit.verify_chain_detailed()
        print(json.dumps(res, indent=2))
        return 0 if res["valid"] else 2
    finally:
        service.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dpdp-shield",
        description="DPDP-aligned PII guardrail proxy for LLM applications.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init-key", help="Generate and save a 256-bit master key (mode 0600).")
    p_init.add_argument("--out", default="data/master.key", help="Key file path")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing key file")
    p_init.set_defaults(func=_cmd_init_key)

    p_sign = sub.add_parser("sign-user", help="Mint an HMAC-signed X-DPDP-User-Token.")
    p_sign.add_argument("user_id", help="Data Principal ID")
    p_sign.add_argument("--purpose", default=None, help="Optional bound purpose claim")
    p_sign.add_argument("--ttl-s", type=int, default=3600, help="Token TTL in seconds")
    p_sign.set_defaults(func=_cmd_sign_user)

    p_serve = sub.add_parser("serve", help="Start the DPDP Shield LLM proxy server.")
    p_serve.add_argument("--host", default=None, help="Bind host (default: 127.0.0.1)")
    p_serve.add_argument("--port", type=int, default=None, help="Bind port (default: 8080)")
    p_serve.add_argument("--db", default=None, help="SQLite database path")
    p_serve.add_argument("--anchor", default=None, help="External audit head anchor file path")
    p_serve.add_argument("--openai-url", default=None, help="Upstream OpenAI-compatible base URL")
    p_serve.add_argument("--anthropic-url", default=None, help="Upstream Anthropic base URL")
    p_serve.add_argument("--mock", action="store_true", help="Use built-in mock LLM upstream")
    p_serve.add_argument("--no-consent", action="store_true", help="Disable consent enforcement (dev only)")
    p_serve.add_argument("--min-confidence", type=float, default=None)
    p_serve.set_defaults(func=_cmd_serve)

    p_scan = sub.add_parser("scan", help="Scan text (or stdin) for Indian PII and output masked JSON.")
    p_scan.add_argument("text", nargs="?", default=None, help="Text to scan (defaults to stdin)")
    p_scan.add_argument("--min-confidence", type=float, default=0.55)
    p_scan.set_defaults(func=_cmd_scan)

    p_erase = sub.add_parser("erase", help="One-call erasure: delete user X everywhere.")
    p_erase.add_argument("user_id", help="Data Principal ID to erase")
    p_erase.add_argument("--db", default=None, help="SQLite database path")
    p_erase.add_argument("--reason", default="data_principal_erasure_request")
    p_erase.set_defaults(func=_cmd_erase)

    p_verify = sub.add_parser("verify-audit", help="Verify SHA-256 hash-chain integrity and head anchor.")
    p_verify.add_argument("--db", default=None, help="SQLite database path")
    p_verify.set_defaults(func=_cmd_verify_audit)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (ConfigurationError, KeyMismatchError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
