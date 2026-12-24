# DPDP Shield Benchmark Report

- **Dataset**: `eval/hinglish_300.jsonl` (300 messy Hinglish messages, 380 synthetic PII entities)
- **Micro Recall**: **100.0%**
- **Micro Precision**: **100.0%**
- **Micro F1**: **100.0%**
- **Hard-Negative False-Positive Rate**: **0/25 (0.0%)**
- **Latency**: p50 `0.0417 ms` | p95 `0.1028 ms` | p99 `0.3354 ms`
- **Sustained Throughput**: `19053.2 msg/sec` (pure Python 3.12 stdlib, single thread)

## Per-Entity Results

| Entity Type | Support | TP | FP | FN | Recall | Precision | F1 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `AADHAAR` | 75 | 75 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| `PAN` | 65 | 65 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| `PHONE` | 70 | 70 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| `UPI_ID` | 70 | 70 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| `BANK_ACCOUNT` | 50 | 50 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| `IFSC` | 45 | 45 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| `CARD` | 5 | 5 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| **MICRO TOTAL** | **380** | **380** | **0** | **0** | **100.0%** | **100.0%** | **100.0%** |

## Reproducing

```bash
python eval/generate_dataset.py
python eval/run_eval.py
```
