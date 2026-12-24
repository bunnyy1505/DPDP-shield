"""Evaluate DPDP Shield detector accuracy and latency on hinglish_300.jsonl."""

from __future__ import annotations

import json
import sys
import time
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from dpdp_shield.detector import ALL_ENTITY_TYPES, PIIDetector


def _norm_val(val: str) -> str:
    """Normalize punctuation/whitespace/case for fair span matching."""
    return "".join(ch for ch in val.lower() if ch.isalnum() or ch == "@")


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int(round((pct / 100.0) * (len(sorted_vals) - 1))))
    return sorted_vals[idx]


def evaluate(dataset_path: Path, write_report: Path | None = None, verbose_misses: bool = True) -> dict:
    rows = [json.loads(line) for line in dataset_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    detector = PIIDetector()

    tp: dict[str, int] = defaultdict(int)
    fp: dict[str, int] = defaultdict(int)
    fn: dict[str, int] = defaultdict(int)
    neg_total = 0
    neg_fp_msgs = 0
    misses: list[dict] = []
    false_positives: list[dict] = []
    latencies_ms: list[float] = []

    # Warmup pass.
    for row in rows[:20]:
        detector.detect(row["text"])

    t_start_all = time.perf_counter()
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

        if row["category"] == "hard_negative":
            neg_total += 1
            if row_has_fp:
                neg_fp_msgs += 1

    total_wall_s = time.perf_counter() - t_start_all
    latencies_ms.sort()

    # Measure multi-iteration steady-state throughput.
    loops = 20
    t_bench = time.perf_counter()
    for _ in range(loops):
        for row in rows:
            detector.detect(row["text"])
    bench_s = time.perf_counter() - t_bench
    throughput = (len(rows) * loops) / bench_s if bench_s > 0 else 0.0

    per_type: dict[str, dict] = {}
    ordered_types = ["AADHAAR", "PAN", "PHONE", "UPI_ID", "BANK_ACCOUNT", "IFSC", "CARD"]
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
    micro_rec = total_tp / (total_tp + total_fn) if (total_tp + total_fn) else 0.0
    micro_prec = total_tp / (total_tp + total_fp) if (total_tp + total_fp) else 0.0
    micro_f1 = (2 * micro_prec * micro_rec / (micro_prec + micro_rec)) if (micro_prec + micro_rec) else 0.0

    summary = {
        "messages": len(rows),
        "total_entities": total_tp + total_fn,
        "micro_recall_pct": round(micro_rec * 100, 2),
        "micro_precision_pct": round(micro_prec * 100, 2),
        "micro_f1_pct": round(micro_f1 * 100, 2),
        "hard_negative_msgs": neg_total,
        "hard_negative_fp_msgs": neg_fp_msgs,
        "hard_negative_fp_rate_pct": round((neg_fp_msgs / neg_total) * 100, 2) if neg_total else 0.0,
        "latency_p50_ms": round(_percentile(latencies_ms, 50), 4),
        "latency_p95_ms": round(_percentile(latencies_ms, 95), 4),
        "latency_p99_ms": round(_percentile(latencies_ms, 99), 4),
        "throughput_msg_per_s": round(throughput, 1),
        "total_single_pass_ms": round(total_wall_s * 1000, 2),
        "per_type": per_type,
        "misses": len(misses),
        "false_positives": len(false_positives),
    }

    print(f"=== DPDP Shield Evaluation ({len(rows)} messy Hinglish messages) ===")
    print(f"{'Entity':<14} {'Support':>7} {'TP':>5} {'FP':>4} {'FN':>4} {'Recall':>8} {'Prec':>8} {'F1':>8}")
    print("-" * 68)
    for et, m in per_type.items():
        print(
            f"{et:<14} {m['support']:>7} {m['tp']:>5} {m['fp']:>4} {m['fn']:>4} "
            f"{m['recall']:>7.2f}% {m['precision']:>7.2f}% {m['f1']:>7.2f}%"
        )
    print("-" * 68)
    print(
        f"{'MICRO TOTAL':<14} {total_tp+total_fn:>7} {total_tp:>5} {total_fp:>4} {total_fn:>4} "
        f"{summary['micro_recall_pct']:>7.2f}% {summary['micro_precision_pct']:>7.2f}% {summary['micro_f1_pct']:>7.2f}%"
    )
    print(
        f"\nHard-negative FP rate: {neg_fp_msgs}/{neg_total} ({summary['hard_negative_fp_rate_pct']}%)"
    )
    print(
        f"Latency: p50={summary['latency_p50_ms']} ms | p95={summary['latency_p95_ms']} ms | "
        f"p99={summary['latency_p99_ms']} ms | throughput={summary['throughput_msg_per_s']} msg/s"
    )

    if verbose_misses and misses:
        print(f"\n--- Misses ({len(misses)}) ---")
        for m in misses[:20]:
            print(f"  [{m['id']}] {m['type']} gold={m['gold']!r} | {m['text']!r}")
    if verbose_misses and false_positives:
        print(f"\n--- False Positives ({len(false_positives)}) ---")
        for f in false_positives[:20]:
            print(f"  [{f['id']}] {f['type']} pred={f['pred']!r} | {f['text']!r}")

    if write_report is not None:
        write_report.parent.mkdir(parents=True, exist_ok=True)
        lines = [
            "# DPDP Shield Benchmark Report",
            "",
            f"- **Dataset**: `eval/hinglish_300.jsonl` ({summary['messages']} messy Hinglish messages, {summary['total_entities']} synthetic PII entities)",
            f"- **Micro Recall**: **{summary['micro_recall_pct']}%**",
            f"- **Micro Precision**: **{summary['micro_precision_pct']}%**",
            f"- **Micro F1**: **{summary['micro_f1_pct']}%**",
            f"- **Hard-Negative False-Positive Rate**: **{summary['hard_negative_fp_msgs']}/{summary['hard_negative_msgs']} ({summary['hard_negative_fp_rate_pct']}%)**",
            f"- **Latency**: p50 `{summary['latency_p50_ms']} ms` | p95 `{summary['latency_p95_ms']} ms` | p99 `{summary['latency_p99_ms']} ms`",
            f"- **Sustained Throughput**: `{summary['throughput_msg_per_s']} msg/sec` (pure Python 3.12 stdlib, single thread)",
            "",
            "## Per-Entity Results",
            "",
            "| Entity Type | Support | TP | FP | FN | Recall | Precision | F1 |",
            "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
        for et, m in per_type.items():
            lines.append(
                f"| `{et}` | {m['support']} | {m['tp']} | {m['fp']} | {m['fn']} | {m['recall']}% | {m['precision']}% | {m['f1']}% |"
            )
        lines.append(
            f"| **MICRO TOTAL** | **{total_tp+total_fn}** | **{total_tp}** | **{total_fp}** | **{total_fn}** | **{summary['micro_recall_pct']}%** | **{summary['micro_precision_pct']}%** | **{summary['micro_f1_pct']}%** |"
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
        write_report.write_text("\n".join(lines) + "\n", encoding="utf-8")

    return summary


def main() -> None:
    ds_path = Path(__file__).resolve().parent / "hinglish_300.jsonl"
    report_path = ROOT / "benchmarks" / "BENCHMARK.md"
    evaluate(ds_path, write_report=report_path, verbose_misses=True)


if __name__ == "__main__":
    main()
