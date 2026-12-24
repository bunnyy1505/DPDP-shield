# DPDP Shield

High-speed, zero-dependency **DPDP Act 2023 / Rules 2025** PII guardrail proxy for LLM applications.

Under India's **Digital Personal Data Protection (DPDP) Rules 2025** (18-month compliance window ending **13 May 2027**), Data Fiduciaries remain responsible for their Data Processors — and **external LLM APIs (OpenAI, Anthropic, Groq, etc.) are processors**. Weak security safeguards carry penalties up to **₹250 crore**.

**DPDP Shield** sits in front of every LLM call to ensure raw Indian personal data never leaves your boundary, every call is authorized by purpose-scoped consent, and any user can be erased everywhere in one API call.

---

## Key Features

- **Drop-in LLM Proxy** (`POST /v1/chat/completions` & `POST /v1/messages`) — works with OpenAI, Anthropic Claude, and any OpenAI-compatible server (vLLM, Ollama, Groq, OpenRouter) with keep-alive connection pooling, bounded concurrency (`503` backpressure), and server-only mock mode (`X-DPDP-Mock` is ignored). Intentionally strips `X-DPDP-*` headers upstream; `stream: true` is rejected cleanly with `400`.
- **Full-Payload Recursive Masking & Unmasking** — recursively masks and restores every string in the JSON payload including `messages[].content`, OpenAI `tool_calls[].function.arguments` (JSON-aware), Anthropic `tool_use.input`, `tools`, `metadata`, and pseudonymizes OpenAI's `user` field while skipping binary `data:` base64 image blobs.
- **High-Speed Hinglish PII Detection** — detects & masks **Aadhaar** (Verhoeff), **PAN** (ITD entity codes), **Indian Phone** (`+91`/`0`/grouped/`4-3-3`), **UPI ID** (85+ NPCI/bank handles, email-safe), **Bank Account** (context-aware 9–18 digits), **IFSC** (known bank prefixes + spaced tolerance), and **Payment Cards** (Luhn + Visa/MC/Amex/RuPay/Maestro IIN).
- **128-Bit Reversible Per-User Token Vault** — deterministic 128-bit tokens (`<PAN_32HEX>`) with explicit collision detection, strict cross-user isolation, and fail-fast master key fingerprint verification (`AES-256-GCM` with `[crypto]` extra, or pure-stdlib `HMAC-SHA256-CTR-ETM`).
- **Authenticated Control Plane & Signed User Tokens** — admin bearer auth (`DPDP_ADMIN_TOKEN`) protects consent, unmask, audit, cache, metrics, and erasure routes; proxy routes verify short-lived HMAC-signed `X-DPDP-User-Token` claims (`sub`, `purpose`, `exp`).
- **Purpose-Scoped Consent & Anchored Audit Log** — requires explicit `allowed_processors` (no silent wildcard), blocks unauthorized calls with `403`, and persists an external signed head anchor (`*.audit.anchor`) to detect **tail truncation** as well as edits/deletions while remaining verifiable after user erasure.
- **One-Call Erasure with Encrypted Outbox (`DELETE /v1/users/{user_id}`)** — fails loudly on mismatched master keys, shreds DEKs & tokens, runs `VACUUM` off-lock, tracks failed downstream hooks in an encrypted retry outbox (`202` + `complete: false` until `POST /v1/erasure/retry` completes), and returns an HMAC-signed, PII-free receipt.
- **Zero Mandatory Dependencies** — pure Python 3.12 stdlib core; optional extras for `cryptography` and `fastapi` (now at route parity).

---

## Architecture

```mermaid
flowchart LR
    App["Your App / Chat UI"] -->|"X-DPDP-User-Id + Purpose"| Proxy["DPDP Shield Proxy"]
    Proxy --> Consent["Consent Registry"]
    Proxy --> Detector["Hinglish PII Detector\n(0.04 ms p50)"]
    Detector --> Vault["Per-User Encrypted Vault\n(DEK + Crypto-Shredding)"]
    Proxy --> Audit["SHA-256 Hash-Chained\nAudit Log (PII-Free)"]
    Vault -->|"Masked prompt only"| LLM["LLM API\n(OpenAI / Anthropic)"]
    LLM -->|"Response w/ tokens"| Vault
    Vault -->|"Unmasked for User X"| App
    Erase["DELETE /v1/users/X"] --> Vault
    Erase --> Consent
    Erase --> Audit
    Erase --> Hooks["Downstream Hooks\n(Vector DB / Cache)"]
```

---

## Benchmark Summary

Evaluated honestly across **four splits** plus **end-to-end HTTP proxy latency** (auth + consent + recursive mask + vault + SQLite WAL + signed audit anchor + mock LLM + unmask):

| Split | Messages | Entities | Recall | Precision | F1 | Neg FP Rate | p50 Latency | Throughput |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Synthetic Train (`seed=20270513`) | 300 | 380 | 100.00% | 100.00% | 100.00% | 0/25 | `0.0904 ms` | `8,525 msg/s` |
| Held-Out Synthetic (`seed=99999991`) | 300 | 380 | 100.00% | 100.00% | 100.00% | 0/25 | `0.0876 ms` | `6,915 msg/s` |
| Hand-Written Adversarial Hinglish | 20 | 28 | 100.00% | 100.00% | 100.00% | 0/1 | `0.1253 ms` | `7,404 msg/s` |
| Benign Indian Prose Corpus | 20 | 0 | 100.00% | 100.00% | 100.00% | 0/20 | `0.0646 ms` | `12,952 msg/s` |

- **End-to-End HTTP Proxy Latency (n=50 keep-alive calls)**: p50 `8.336 ms` | p95 `9.837 ms` | p99 `11.713 ms`.

See full report in [benchmarks/BENCHMARK.md](benchmarks/BENCHMARK.md).

> **Honest note on scope:** Unseen real-world traffic may still include phonetic numbers written in words (*"nau aath saat..."*), completely unlabeled bank account digits with no nearby bank/IFSC context, or novel non-standard UPI handles. Combine DPDP Shield with an optional secondary NER check if your risk profile requires catching free-form names/addresses.

---

## Web Console (No Commands Needed)

Double-click **`start_platform.bat`** (Windows) or run:

```powershell
.\start_platform.ps1
```

It auto-generates `data\master.key` (mode `0600`), prints a session `DPDP_ADMIN_TOKEN`, starts the proxy in mock mode, and opens **`http://127.0.0.1:8080/`** with:
- **PII Masking Lab** — test Hinglish/Devanagari messages, inspect Verhoeff/Luhn validators, mask & unmask live
- **LLM Proxy Playground** — call OpenAI/Anthropic routes (incl. tool-call JSON & `stream: true` → `400` testing) with auto-minted signed user tokens
- **Consent Manager** — grant explicit processor-scoped consents and revoke them in one click
- **Audit & Erasure** — live KPIs, hash-chain + anchor verification, one-call `DELETE /v1/users/{id}` receipt, and outbox retry

---

## Quickstart (CLI / API)

Requires **Python 3.11+**.

```bash
# Run the test suite (27 tests)
python -m unittest discover -s tests -v

# Run multi-split & end-to-end proxy benchmarks
python eval/run_eval.py

# Generate a persistent 256-bit master key (mode 0600)
python -m dpdp_shield.cli init-key --out data/master.key

# Start the hardened proxy (requires master key + admin token)
export DPDP_MASTER_KEY_FILE=data/master.key
export DPDP_ADMIN_TOKEN="$(python -c 'import secrets; print(secrets.token_hex(24))')"
python -m dpdp_shield.cli serve --mock --port 8080
```

> On Windows PowerShell, set `$env:PYTHONPATH="src"` if running `python -m dpdp_shield.cli` without `pip install -e .`.

### API Walkthrough

```bash
# 1. Grant purpose-scoped consent (explicit processors required; admin auth required)
curl -X POST http://127.0.0.1:8080/v1/consents \
  -H "Authorization: Bearer $DPDP_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"user_id":"user_42","purpose":"kyc_support","allowed_processors":["openai","anthropic"]}'

# 2. Mint a short-lived signed user-context token on your backend
USER_TOKEN=$(python -m dpdp_shield.cli sign-user user_42 --purpose kyc_support)

# 3. Call OpenAI-compatible proxy endpoint (stream=true is rejected with 400)
curl -X POST http://127.0.0.1:8080/v1/chat/completions \
  -H "Content-Type: application/json" \
  -H "X-DPDP-User-Token: $USER_TOKEN" \
  -H "X-DPDP-Purpose: kyc_support" \
  -H "Authorization: Bearer $OPENAI_API_KEY" \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"bhai pan ABCPE1234F aur upi amit@ybl check kr"}]}'

# 4. Verify tamper-evident audit hash chain + external head anchor
curl -H "Authorization: Bearer $DPDP_ADMIN_TOKEN" http://127.0.0.1:8080/v1/audit/verify

# 5. One-call Right to Erasure (200 complete, or 202 partial_pending with outbox retry)
curl -X DELETE -H "Authorization: Bearer $DPDP_ADMIN_TOKEN" http://127.0.0.1:8080/v1/users/user_42
```

### Optional Extras

```bash
pip install -e ".[crypto]"   # Enables AES-256-GCM AEAD via cryptography
pip install -e ".[fastapi]"  # Enables dpdp_shield.fastapi_app ASGI adapter
```

---

## DPDP Act 2023 / Rules 2025 Alignment

| Requirement | How DPDP Shield Implements It |
| :--- | :--- |
| Reasonable security safeguards | PII stripped before reaching LLM APIs; envelope-encrypted per-user vault; `X-DPDP-*` headers never forwarded upstream. |
| Notice & purpose-scoped consent | Every proxy call validates an active, non-expired consent matching `(user, purpose, processor)`; missing/revoked returns `403`. |
| Consent withdrawal | `POST /v1/consents/revoke` immediately blocks subsequent calls for that purpose. |
| Verifiable audit trail | Append-only SHA-256 hash chain logs purpose, consent ID, processor, and masked entity counts with zero raw PII. |
| Right to erasure (§12) | `DELETE /v1/users/{id}` crypto-shreds DEKs, deletes tokens/caches/consents, invokes downstream hooks, unlinks audit salt, runs `VACUUM`, and issues an HMAC-signed receipt. |

---

## Project Layout

```text
dpdp-shield/
├── src/dpdp_shield/
│   ├── config.py        # Env-driven ShieldConfig
│   ├── db.py            # SQLite WAL + PRAGMA secure_delete=ON
│   ├── validators.py    # Verhoeff, Luhn, PAN, IFSC, UPI, Indian phone
│   ├── detector.py      # Hinglish normalization + fast context-aware detector
│   ├── vault.py         # Per-user encrypted token vault + crypto-shredding
│   ├── consent.py       # ConsentRegistry + hash-chained unlinkable AuditLogger
│   ├── erasure.py       # One-call ErasureManager + signed receipts
│   ├── service.py       # Orchestrator facade + mock upstream
│   ├── proxy.py         # Zero-dep ThreadingHTTPServer proxy
│   ├── fastapi_app.py   # Optional FastAPI ASGI adapter
│   └── cli.py           # serve / scan / erase / verify-audit CLI
├── eval/
│   ├── generate_dataset.py
│   ├── hinglish_300.jsonl
│   └── run_eval.py
├── tests/               # Unit & live HTTP integration tests
└── benchmarks/BENCHMARK.md
```

## License

MIT
