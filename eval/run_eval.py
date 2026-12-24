"""Evaluate DPDP Shield detector accuracy, generalization, and end-to-end proxy latency."""

from __future__ import annotations

import http.client
import json
import secrets
import sys
import tempfile
import threading
import time
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "eval"))

from dpdp_shield.auth import sign_user_token
from dpdp_shield.config import ShieldConfig
from dpdp_shield.detector import PIIDetector
from dpdp_shield.proxy import create_server
from generate_dataset import generate


def _norm_val(val: str) -> str:
    """Normalize punctuation/whitespace/case for fair span matching."""
    return "".join(ch for ch in val.lower() if ch.isalnum() or ch == "@")


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int(round((pct / 100.0) * (len(sorted_vals) - 1))))
    return sorted_vals[idx]


def evaluate_rows(rows: list[dict], name: str, verbose_misses: bool = False) -> dict:
    detector = PIIDetector()

    tp: dict[str, int] = defaultdict(int)
    fp: dict[str, int] = defaultdict(int)
    fn: dict[str, int] = defaultdict(int)
    neg_total = 0
    neg_fp_msgs = 0
    misses: list[dict] = []
    false_positives: list[dict] = []
    latencies_ms: list[float] = []

    for row in rows[:20]:
        detector.detect(row["text"])

    for row in rows:
        text = row["text"]
        t0 = time.perf_counter()
        preds = detector.detect(text)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        gold_pool = [(e["entity_type"], _norm_val(e["value"]), e["value"]) for e in row["entities"]]
        pred_pool = [(m.entity_type, _norm_val(m.value), m.value) for m in preds]

        matched_gold: set[int] = set()
        matched_pred: set[int] = set()
        for pi, (pt, pv, _) in enumerate(pred_pool):
            for gi, (gt, gv, _) in enumerate(gold_pool):
                if gi in matched_gold:
                    continue
                if pt == gt and pv == gv:
                    matched_gold.add(gi)
                    matched_pred.add(pi)
                    tp[gt] += 1
                    break

        for gi, (gt, _, graw) in enumerate(gold_pool):
            if gi not in matched_gold:
                fn[gt] += 1
                misses.append({"id": row["id"], "type": gt, "gold": graw, "text": text})

        row_has_fp = False
        for pi, (pt, _, praw) in enumerate(pred_pool):
            if pi not in matched_pred:
                fp[pt] += 1
                row_has_fp = True
                false_positives.append({"id": row["id"], "type": pt, "pred": praw, "text": text})

        if not row["entities"]:
            neg_total += 1
            if row_has_fp:
                neg_fp_msgs += 1

    latencies_ms.sort()

    loops = 10 if len(rows) >= 100 else 20
    t_bench = time.perf_counter()
    for _ in range(loops):
        for row in rows:
            detector.detect(row["text"])
    bench_s = time.perf_counter() - t_bench
    throughput = (len(rows) * loops) / bench_s if bench_s > 0 else 0.0

    ordered_types = ["AADHAAR", "PAN", "PHONE", "UPI_ID", "BANK_ACCOUNT", "IFSC", "CARD"]
    per_type: dict[str, dict] = {}
    for et in ordered_types:
        t_p, f_p, f_n = tp[et], fp[et], fn[et]
        if t_p == 0 and f_p == 0 and f_n == 0:
            continue
        rec = t_p / (t_p + f_n) if (t_p + f_n) else 0.0
        prec = t_p / (t_p + f_p) if (t_p + f_p) else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
        per_type[et] = {
            "support": t_p + f_n,
            "tp": t_p,
            "fp": f_p,
            "fn": f_n,
            "recall": round(rec * 100, 2),
            "precision": round(prec * 100, 2),
            "f1": round(f1 * 100, 2),
        }

    total_tp = sum(tp.values())
    total_fp = sum(fp.values())
    total_fn = sum(fn.values())
    micro_rec = (total_tp / (total_tp + total_fn) * 100) if (total_tp + total_fn) else 100.0
    micro_prec = (total_tp / (total_tp + total_fp) * 100) if (total_tp + total_fp) else (100.0 if total_fp == 0 else 0.0)
    micro_f1 = (2 * micro_prec * micro_rec / (micro_prec + micro_rec)) if (micro_prec + micro_rec) else 0.0

    print(f"\n=== {name} ({len(rows)} messages, {total_tp+total_fn} entities) ===")
    if per_type:
        print(f"{'Entity':<14} {'Support':>7} {'TP':>5} {'FP':>4} {'FN':>4} {'Recall':>8} {'Prec':>8} {'F1':>8}")
        print("-" * 68)
        for et, m in per_type.items():
            print(
                f"{et:<14} {m['support']:>7} {m['tp']:>5} {m['fp']:>4} {m['fn']:>4} "
                f"{m['recall']:>7.2f}% {m['precision']:>7.2f}% {m['f1']:>7.2f}%"
            )
    print(
        f"Summary: Recall={micro_rec:.2f}% | Prec={micro_prec:.2f}% | F1={micro_f1:.2f}% | "
        f"Neg-FP={neg_fp_msgs}/{neg_total} | p50={_percentile(latencies_ms, 50):.4f}ms | "
        f"p95={_percentile(latencies_ms, 95):.4f}ms | throughput={throughput:.1f} msg/s"
    )
    if verbose_misses and misses:
        for m in misses:
            print(f"  MISS [{m['id']}] {m['type']} gold={m['gold']!r} | {m['text']!r}")
    if verbose_misses and false_positives:
        for f in false_positives:
            print(f"  FP   [{f['id']}] {f['type']} pred={f['pred']!r} | {f['text']!r}")

    return {
        "name": name,
        "messages": len(rows),
        "entities": total_tp + total_fn,
        "tp": total_tp,
        "fp": total_fp,
        "fn": total_fn,
        "recall_pct": round(micro_rec, 2),
        "precision_pct": round(micro_prec, 2),
        "f1_pct": round(micro_f1, 2),
        "neg_total": neg_total,
        "neg_fp_msgs": neg_fp_msgs,
        "p50_ms": round(_percentile(latencies_ms, 50), 4),
        "p95_ms": round(_percentile(latencies_ms, 95), 4),
        "p99_ms": round(_percentile(latencies_ms, 99), 4),
        "throughput_msg_per_s": round(throughput, 1),
        "per_type": per_type,
    }


def benchmark_e2e_proxy(iterations: int = 50) -> dict:
    """Measure end-to-end HTTP proxy overhead (auth + consent + mask + vault + audit + mock + unmask)."""
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "bench.db"
        cfg = ShieldConfig(
            master_key=secrets.token_bytes(32),
            db_path=db_path,
            host="127.0.0.1",
            port=0,
            use_mock_upstream=True,
            admin_token="bench-admin-token",
            require_admin_auth=True,
            require_signed_user_token=True,
            audit_anchor_path=db_path.with_suffix(".audit.anchor"),
        )
        server, service = create_server(cfg)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            service.consents.grant_consent(
                "bench_user", "kyc_support", allowed_processors=["openai"]
            )
            user_tok = sign_user_token(
                cfg.effective_user_token_secret, "bench_user", purpose="kyc_support"
            )
            body = json.dumps(
                {
                    "model": "gpt-4o-mini",
                    "messages": [
                        {
                            "role": "user",
                            "content": "bhai pan ABCPE1234F aur upi rahul@ybl aur phone +91 98765 43210 h",
                        }
                    ],
                }
            ).encode("utf-8")
            headers = {
                "Content-Type": "application/json",
                "Content-Length": str(len(body)),
                "X-DPDP-User-Token": user_tok,
                "X-DPDP-Purpose": "kyc_support",
            }
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            # Warmup
            for _ in range(5):
                conn.request("POST", "/v1/chat/completions", body=body, headers=headers)
                conn.getresponse().read()

            lat_ms: list[float] = []
            for _ in range(iterations):
                t0 = time.perf_counter()
                conn.request("POST", "/v1/chat/completions", body=body, headers=headers)
                resp = conn.getresponse()
                resp.read()
                lat_ms.append((time.perf_counter() - t0) * 1000.0)
                assert resp.status == 200
            conn.close()
            lat_ms.sort()
            res = {
                "iterations": iterations,
                "p50_ms": round(_percentile(lat_ms, 50), 3),
                "p95_ms": round(_percentile(lat_ms, 95), 3),
                "p99_ms": round(_percentile(lat_ms, 99), 3),
            }
            print(
                f"\n=== End-to-End Proxy Latency (mock upstream, SQLite WAL + anchor, n={iterations}) ==="
            )
            print(f"p50={res['p50_ms']} ms | p95={res['p95_ms']} ms | p99={res['p99_ms']} ms")
            return res
        finally:
            server.shutdown()
            server.server_close()
            service.close()


def _load_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def main() -> None:
    eval_dir = Path(__file__).resolve().parent
    train_rows = _load_jsonl(eval_dir / "hinglish_300.jsonl")
    heldout_rows = generate(seed=99999991)
    adv_rows = _load_jsonl(eval_dir / "adversarial_hinglish.jsonl")
    benign_rows = _load_jsonl(eval_dir / "benign_indian.jsonl")

    s_train = evaluate_rows(train_rows, "Synthetic Train Split (seed=20270513)")
    s_held = evaluate_rows(heldout_rows, "Held-Out Synthetic Split (seed=99999991)", verbose_misses=True)
    s_adv = evaluate_rows(adv_rows, "Hand-Written Adversarial Hinglish", verbose_misses=True)
    s_benign = evaluate_rows(benign_rows, "Benign Indian Prose Corpus", verbose_misses=True)
    e2e = benchmark_e2e_proxy(iterations=50)

    report_path = ROOT / "benchmarks" / "BENCHMARK.md"
    lines = [
        "# DPDP Shield Benchmark Report",
        "",
        "Honest multi-split evaluation covering train-seed synthetic, held-out synthetic, hand-written adversarial Hinglish, benign Indian prose (FP rate), and full end-to-end HTTP proxy latency.",
        "",
        "## Split Comparison",
        "",
        "| Split | Messages | Entities | Recall | Precision | F1 | Neg FP Rate | p50 Latency | Throughput |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for s in (s_train, s_held, s_adv, s_benign):
        neg_str = f"{s['neg_fp_msgs']}/{s['neg_total']}" if s["neg_total"] else "n/a"
        lines.append(
            f"| {s['name']} | {s['messages']} | {s['entities']} | {s['recall_pct']}% | {s['precision_pct']}% | "
            f"{s['f1_pct']}% | {neg_str} | `{s['p50_ms']} ms` | `{s['throughput_msg_per_s']} msg/s` |"
        )
    lines.extend(
        [
            "",
            "## End-to-End Proxy Latency (Mock Upstream, Auth + Consent + Mask + Vault + Audit Anchor + Unmask)",
            "",
            f"- **Iterations**: {e2e['iterations']} HTTP keep-alive calls",
            f"- **p50**: `{e2e['p50_ms']} ms` | **p95**: `{e2e['p95_ms']} ms` | **p99**: `{e2e['p99_ms']} ms`",
            "",
            "## Per-Entity Breakdown (Synthetic Train Split, 300 messages)",
            "",
            "| Entity Type | Support | TP | FP | FN | Recall | Precision | F1 |",
            "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for et, m in s_train["per_type"].items():
        lines.append(
            f"| `{et}` | {m['support']} | {m['tp']} | {m['fp']} | {m['fn']} | {m['recall']}% | {m['precision']}% | {m['f1']}% |"
        )
    lines.extend(
        [
            "",
            "## Reproducing",
            "",
            "```bash",
            "python eval/generate_dataset.py",
            "python eval/run_eval.py",
            "```",
        ]
    )
    report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
