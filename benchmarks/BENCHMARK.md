# DPDP Shield Benchmark Report

Honest multi-split evaluation covering train-seed synthetic, held-out synthetic, hand-written adversarial Hinglish, benign Indian prose (FP rate), and full end-to-end HTTP proxy latency.

## Split Comparison

| Split | Messages | Entities | Recall | Precision | F1 | Neg FP Rate | p50 Latency | Throughput |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Synthetic Train Split (seed=20270513) | 300 | 380 | 100.0% | 100.0% | 100.0% | 0/25 | `0.0904 ms` | `8525.0 msg/s` |
| Held-Out Synthetic Split (seed=99999991) | 300 | 380 | 100.0% | 100.0% | 100.0% | 0/25 | `0.0876 ms` | `6915.1 msg/s` |
| Hand-Written Adversarial Hinglish | 20 | 28 | 100.0% | 100.0% | 100.0% | 0/1 | `0.1253 ms` | `7404.0 msg/s` |
| Benign Indian Prose Corpus | 20 | 0 | 100.0% | 100.0% | 100.0% | 0/20 | `0.0646 ms` | `12952.2 msg/s` |

## End-to-End Proxy Latency (Mock Upstream, Auth + Consent + Mask + Vault + Audit Anchor + Unmask)

- **Iterations**: 50 HTTP keep-alive calls
- **p50**: `8.336 ms` | **p95**: `9.837 ms` | **p99**: `11.713 ms`

## Per-Entity Breakdown (Synthetic Train Split, 300 messages)

| Entity Type | Support | TP | FP | FN | Recall | Precision | F1 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `AADHAAR` | 75 | 75 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| `PAN` | 65 | 65 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| `PHONE` | 70 | 70 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| `UPI_ID` | 70 | 70 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| `BANK_ACCOUNT` | 50 | 50 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| `IFSC` | 45 | 45 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| `CARD` | 5 | 5 | 0 | 0 | 100.0% | 100.0% | 100.0% |

## Reproducing

```bash
python eval/generate_dataset.py
python eval/run_eval.py
```
