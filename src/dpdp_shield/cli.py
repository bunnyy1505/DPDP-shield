"""Command-line interface for DPDP Shield."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .config import ShieldConfig
from .detector import PIIDetector, mask_text
from .proxy import run_server
from .service import ShieldService


def _cmd_serve(args: argparse.Namespace) -> int:
    base = ShieldConfig.from_env()
    cfg = ShieldConfig(
        db_path=Path(args.db) if args.db else base.db_path,
        master_key=base.master_key,
        host=args.host or base.host,
        port=args.port if args.port is not None else base.port,
        upstream_openai_url=args.openai_url or base.upstream_openai_url,
        upstream_anthropic_url=args.anthropic_url or base.upstream_anthropic_url,
        use_mock_upstream=True if args.mock else base.use_mock_upstream,
        require_consent=False if args.no_consent else base.require_consent,
        min_confidence=args.min_confidence if args.min_confidence is not None else base.min_confidence,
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


def _cmd_erase(args: argparse.Namespace) -> int:
    cfg = ShieldConfig.from_env()
    if args.db:
        cfg = ShieldConfig(db_path=Path(args.db), master_key=cfg.master_key)
    service = ShieldService(cfg)
    try:
        receipt = service.erase_user(args.user_id, reason=args.reason)
        print(json.dumps(receipt, indent=2))
    finally:
        service.close()
    return 0


def _cmd_verify_audit(args: argparse.Namespace) -> int:
    cfg = ShieldConfig.from_env()
    if args.db:
        cfg = ShieldConfig(db_path=Path(args.db), master_key=cfg.master_key)
    service = ShieldService(cfg)
    try:
        valid, checked, broken_seq = service.audit.verify_chain()
        print(json.dumps({"valid": valid, "entries_checked": checked, "broken_seq": broken_seq}, indent=2))
        return 0 if valid else 2
    finally:
        service.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dpdp-shield",
        description="DPDP-aligned PII guardrail proxy for LLM applications.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Start the DPDP Shield LLM proxy server.")
    p_serve.add_argument("--host", default=None, help="Bind host (default: 127.0.0.1)")
    p_serve.add_argument("--port", type=int, default=None, help="Bind port (default: 8080)")
    p_serve.add_argument("--db", default=None, help="SQLite database path")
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

    p_verify = sub.add_parser("verify-audit", help="Verify SHA-256 hash-chain integrity of audit log.")
    p_verify.add_argument("--db", default=None, help="SQLite database path")
    p_verify.set_defaults(func=_cmd_verify_audit)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
