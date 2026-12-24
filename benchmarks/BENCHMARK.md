# DPDP Shield Benchmark Report

- **Dataset**: `eval/hinglish_300.jsonl` (300 messy Hinglish messages, 380 synthetic PII entities)
- **Micro Recall**: **96.32%**
- **Micro Precision**: **99.73%**
- **Micro F1**: **97.99%**
- **Hard-Negative False-Positive Rate**: **0/25 (0.0%)**
- **Latency**: p50 `0.1093 ms` | p95 `0.4899 ms` | p99 `0.7227 ms`
- **Sustained Throughput**: `7419.3 msg/sec` (pure Python 3.12 stdlib, single thread)

## Per-Entity Results

| Entity Type | Support | TP | FP | FN | Recall | Precision | F1 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `AADHAAR` | 75 | 68 | 0 | 7 | 90.67% | 100.0% | 95.1% |
| `PAN` | 65 | 65 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| `PHONE` | 70 | 65 | 0 | 5 | 92.86% | 100.0% | 96.3% |
| `UPI_ID` | 70 | 70 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| `BANK_ACCOUNT` | 50 | 49 | 0 | 1 | 98.0% | 100.0% | 98.99% |
| `IFSC` | 45 | 44 | 0 | 1 | 97.78% | 100.0% | 98.88% |
| `CARD` | 5 | 5 | 1 | 0 | 100.0% | 83.33% | 90.91% |
| **MICRO TOTAL** | **380** | **366** | **1** | **14** | **96.32%** | **99.73%** | **97.99%** |

## Reproducing

```bash
python eval/generate_dataset.py
python eval/run_eval.py
```
