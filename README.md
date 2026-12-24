# DPDP Shield

High-speed, zero-dependency **DPDP Act 2023 / Rules 2025** PII guardrail proxy for LLM applications.

Under India's **Digital Personal Data Protection (DPDP) Rules 2025** (18-month compliance window ending **13 May 2027**), Data Fiduciaries remain responsible for their Data Processors — and **external LLM APIs (OpenAI, Anthropic, Groq, etc.) are processors**. Weak security safeguards carry penalties up to **₹250 crore**.

**DPDP Shield** sits in front of every LLM call to ensure raw Indian personal data never leaves your boundary, every call is authorized by purpose-scoped consent, and any user can be erased everywhere in one API call.

---

## Key Features

- **Drop-in LLM Proxy** (`POST /v1/chat/completions` & `POST /v1/messages`) — works with OpenAI, Anthropic Claude, and any OpenAI-compatible server (vLLM, Ollama, Groq, OpenRouter). Intentionally strips `X-DPDP-*` headers so even internal user IDs never leak upstream.
- **High-Speed Hinglish PII Detection** — detects & masks **Aadhaar** (Verhoeff checksum), **PAN** (ITD entity validation), **Indian Phone** (`+91`/`0`/grouped/`4-3-3`), **UPI ID** (85+ NPCI/bank handles, email-safe), **Bank Account** (context-aware 9–18 digits), **IFSC** (known bank prefixes + spaced tolerance), and **Payment Cards** (Luhn + IIN). Handles Devanagari digits (`०-९`), zero-width obfuscation, lowercase typos, and Hinglish cue words (`khata`, `adhar`, `bhej do`, `nmbr`).
- **Reversible Per-User Token Vault** — deterministic per-user tokens (`<PAN_A1B2C3D4>`) preserve multi-turn LLM reasoning with strict cross-user isolation. Envelope-encrypted using per-user 256-bit DEKs (`AES-256-GCM` with `[crypto]` extra, or pure-stdlib `HMAC-SHA256-CTR-ETM`).
- **Consent Registry & Hash-Chained Audit Log** — blocks LLM calls with `403` when consent is missing, expired, revoked, or scoped to a different purpose/processor. Every call appends a PII-free record to a SHA-256 hash chain verifiable via `GET /v1/audit/verify`.
- **One-Call Erasure (`DELETE /v1/users/{user_id}`)** — crypto-shreds the user's DEK, deletes all vault tokens & cached payloads (`PRAGMA secure_delete = ON` + `VACUUM`), deletes consent rows, fires downstream erasure hooks (vector DB / caches), and unlinks the user from historical audit logs by deleting their `audit_salt` — **keeping the SHA-256 hash chain 100% verifiable after erasure**. Returns an HMAC-signed, PII-free erasure receipt.
- **Zero Mandatory Dependencies** — pure Python 3.12 stdlib core; optional extras for `cryptography` and `fastapi`.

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

Evaluated on `eval/hinglish_300.jsonl` — **300 messy Hinglish messages** containing **380 synthetic PII entities** (generated with valid synthetic Verhoeff/Luhn checksums; zero real people's data) plus **25 hard-negative trap messages** (order IDs, UTRs, invoices, regular emails, OTPs, dates).

| Stage | Micro Recall | Micro Precision | Micro F1 | Hard-Neg FP Rate | p50 Latency | Throughput |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Initial baseline | 96.32% | 99.73% | 97.99% | 0/25 (0.0%) | 0.109 ms | 7,419 msg/s |
| After tuning + fast paths | **100.00%** | **100.00%** | **100.00%** | **0/25 (0.0%)** | **0.042 ms** | **19,053 msg/s** |

See full per-entity breakdown in [benchmarks/BENCHMARK.md](benchmarks/BENCHMARK.md).

> **Honest note on scope:** The 100% score is measured on our reproducible synthetic Hinglish benchmark (`seed=20270513`). Unseen real-world traffic may include phonetic numbers written in words (*"nau aath saat..."*), completely unlabeled bank account digits with no nearby bank/IFSC context, or novel non-standard UPI handles. Combine DPDP Shield with an optional secondary NER check if your risk profile requires catching free-form names/addresses.

---

## Quickstart (Zero Dependencies)

Requires **Python 3.11+**.

```bash
# Run the test suite
python -m unittest discover -s tests -v

# Regenerate the 300-message Hinglish set & run benchmarks
python eval/generate_dataset.py
python eval/run_eval.py

# Quick CLI scan
python -m dpdp_shield.cli scan "bhai mera pan ABCPE1234F aur upi rahul@ybl h"

# Start the proxy server with built-in mock LLM (no API key needed)
python -m dpdp_shield.cli serve --mock --port 8080
```

> On Windows PowerShell, set `PYTHONPATH=src` if running `python -m dpdp_shield.cli` without `pip install -e .`.

### API Walkthrough

```bash
# 1. Grant purpose-scoped consent
curl -X POST http://127.0.0.1:8080/v1/consents \
  -H "Content-Type: application/json" \
  -d '{"user_id":"user_42","purpose":"kyc_support","allowed_processors":["openai","anthropic"]}'

# 2. Call OpenAI-compatible proxy endpoint
curl -X POST http://127.0.0.1:8080/v1/chat/completions \
  -H "Content-Type: application/json" \
  -H "X-DPDP-User-Id: user_42" \
  -H "X-DPDP-Purpose: kyc_support" \
  -H "Authorization: Bearer $OPENAI_API_KEY" \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"bhai pan ABCPE1234F aur upi amit@ybl check kr"}]}'

# 3. Verify tamper-evident audit hash chain
curl http://127.0.0.1:8080/v1/audit/verify

# 4. One-call Right to Erasure (delete user_42 everywhere)
curl -X DELETE http://127.0.0.1:8080/v1/users/user_42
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
