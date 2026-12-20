# Evaluation record

**Decision** · Keep the staging stack in rules-only mode. The research ensemble did not improve block recall over the revised rules. Its review load was too high. The bundled models also reduced block recall on this sample.

## Classification and cost

Each mode scored the same 1,000 normal and 1,000 anomalous test records. A positive means a **BLOCK** verdict. ALLOW and MONITOR remain negatives, even if a review tag is attached.

| Engine | Normal blocked | Anomalous blocked | Block precision | Anomaly recall | p50 / p95 / p99 (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| Revised rules | 0 | 147 | 100% | 14.7% | 0.116 / 0.265 / 0.291 |
| Rules + bundled models | 0 | 101 | 100% | 10.1% | 3.138 / 3.331 / 3.445 |
| Rules + research candidate | 0 | 147 | 100% | 14.7% | 3.189 / 3.430 / 3.602 |

**Interpretation** · Zero observed false blocks on 1,000 normal requests gives limited evidence. The rules forwarded 853 of 1,000 labeled anomalies. The [CSIC description](https://www.impactcybertrust.org/dataset_view?idDataset=940) includes malformed but harmless behavior among anomalies, so this number cannot be translated into the fraction of malicious requests missed in service. The artificial class balance also changes precision.

On an earlier development sample the original rules blocked 161 normal and 444 anomalous requests. The revised rules blocked zero normal and 149 anomalous requests on that same sample. Ordinary field names had inflated both numbers. Regression tests cover normal browser media ranges and common form field names. Validation and final test sets use separate record indices. Dataset generation can still produce repeated templates.

**Operator workload** · In the final sample the research model flagged 718 normal requests and 578 anomalies for review. A separate reservoir sample of 1,000 [historical NASA requests](https://github.com/greymd/NASA-HTTP) had zero blocks across all modes, with 1,000 review tags from the bundled model and 576 from the research candidate. Only method and path were available to inference for that trace. No maliciousness labels exist, so those are alert counts, not false-positive rates.

## Method

- Offline evaluation only. The harness never sends archived requests over a network. It checks file hashes, samples by seed, warms the engine with ten calls and times the full Python analysis function with a monotonic clock. Latency excludes Redis, SQL, IP reputation and upstream I/O. Drift recording is disabled.
- The bundled models use the 406-row synthetic generator. The optional research candidate draws from the bundled features, the CSIC normal training partition and a reserved portion of the anomalous corpus. The first three sample partitions are excluded from its anomalous pool. The harness also discards training vectors identical to evaluated feature vectors and balances remaining rows by downsampling. With the default test split, 14,470 rows remain, half per label. The candidate lives only in memory.
- The historical traffic is from August 1995. Its traffic mix, limited fields and age make it useful for checking unexpected review volume. It cannot validate modern API security. A deployment decision requires current, legally collected, application-specific labels, including representative benign traffic, and a predeclared error budget.

## Reproduce

Use the activated Python 3.12 environment after building the bundled dataset and training the models. Obtain the three original CSIC text files from the [pinned research mirror](https://github.com/msudol/Web-Application-Attack-Datasets/tree/424c6e1c1951570473d9d6c0227eaaac6fdd6d02/OriginalDataSets/csic_2010) and the August archive from the [pinned NASA mirror](https://github.com/greymd/NASA-HTTP/tree/71a2181bdcebd95d2c1b39046d29e49d9774ce17). Keep the archives private and outside Git. The filenames below match the [integrity checks](../benchmark/corpora.py).

```text
data/evaluation/
  normalTrafficTraining.txt
  normalTrafficTest.txt
  anomalousTrafficTest.txt
  aug.gz  (NASA_access_log_Aug95.gz)
```

```bash
python ml/dataset_builder.py
python ml/trainer.py
OMP_NUM_THREADS=2 python -m benchmark.run_benchmark data/evaluation --split test --candidate
```

The command prints aggregate JSON after progress messages. The recorded timings came from one local macOS ARM64 run and will vary. Keep the default count and seeds for comparisons. Use the [operations guide](operations.md) for the separate end-to-end proxy measurement.
