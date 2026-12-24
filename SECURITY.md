# Security Policy

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities (especially anything involving PII leakage, authentication bypass, vault decryption, or erasure gaps).

Report issues privately to the maintainer at `gunderaoakhil9@gmail.com` with:
- Affected component and commit hash
- Minimal reproduction steps using **synthetic** data only (never real Aadhaar, PAN, phone, UPI, or bank details)
- Impact assessment

## Deployment Hardening Checklist

1. Generate a 256-bit `DPDP_MASTER_KEY` (or `DPDP_MASTER_KEY_FILE` created with `dpdp-shield init-key`, mode `0600`) and store it in a KMS/secret manager.
2. Always set a strong random `DPDP_ADMIN_TOKEN`. Do **not** set `DPDP_ALLOW_UNAUTHENTICATED=1` outside local development.
3. Mint short-lived `X-DPDP-User-Token` credentials on your backend (bound to `sub` and `purpose`) instead of trusting raw client headers.
4. Keep `DPDP_AUDIT_ANCHOR_PATH` on a separate volume (or periodically export its head hash to immutable object storage) to detect database rollback or tail truncation.
5. Keep `DPDP_ENABLE_REQUEST_CACHE=0` unless you explicitly need encrypted cache retrieval; when enabled, ensure the background purge interval runs continuously.
6. Run behind TLS termination (reverse proxy / load balancer) when exposing beyond `127.0.0.1`.
7. Install `dpdp-shield[crypto]` in production to enable hardware-accelerated `AES-256-GCM` instead of the pure-stdlib fallback cipher.
