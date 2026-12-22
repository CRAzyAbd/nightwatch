# Evaluation record

**Decision** · Keep the staging stack in rules-only mode. The research ensemble did not improve block recall over the revised rules. Its review load was too high. After the rule floor change, the bundled models match the default rules on both samples but add latency.

See [labelled results by application](public-apps.md) for the WordPress, crAPI and VAmPI comparisons. Those captures have their own labels and limitations. The production trace below measures a different outcome.

## Production trace and pilot decision

**Hold enforcement.** On the [Lucz production archive](https://doi.org/10.5281/zenodo.17178461) (Géza Lucz, CC BY 4.0), the default rules blocked 20 and allowed 47,541 of 47,561 transactions with an explicit ModSecurity intervention. This is 0.042% block agreement. All 30 files were processed offline. Selection used the intervention marker in audit section H from 142,705 total transactions. Every selected request line parsed. The detector saw only the method, request target, available section C body, Accept, Content-Type and User-Agent. Responses, rule findings, IP history and labels were excluded. No profile or ML model was fitted or used.

The [publication](https://www.mdpi.com/2306-5729/10/11/186) describes path tokenization and value masking. Only 42 selected requests had a retained nonempty body. The other firewall's interventions can include policy decisions outside these rules. There is no independently reviewed benign control group here. Agreement cannot measure precision, false blocks or attack recall. Avoid tuning to redacted tokens. The synthetic application profile result below cannot be projected onto this site.

Download the original `owasp.zip` separately and keep it outside the repository. The evaluator verifies the SHA-256 digest and reads the archive in memory without extraction or network replay.

```bash
ML_ENABLED=false python -m benchmark.field_validation --archive ../owasp.zip
```

### Precision without lost detections

Compare two frozen profiles on identical labelled rows. Use the format below. The default comparison mode is `known_routes`. Omit `--baseline` to compare with rules alone. The command runs the engine offline with ML disabled.

```bash
ML_ENABLED=false python -m benchmark.precision ../holdout.jsonl ../candidate.json --baseline ../current.json --mode known_routes
```

An observed improvement requires higher block precision (true positives divided by all blocks), zero previously blocked positives lost, and zero newly blocked benign records. A MONITOR decision counts as forwarded. A gain on another request cannot offset a regression. Undefined precision triggers a hold. The independent readiness screen also requires the 95% Wilson upper false-block bound to be at most 1% and the lower recall bound to be at least 50% by default. These are screening thresholds. An improvement on repeated, previously observed records cannot establish a population-level gain. Use separate windows for fitting, development and final verification.

### Screen a draft against independent benign traffic

Use two approved, disjoint benign application windows in the private format below. Keep a third, later labelled window for measuring precision and recall.

```bash
ML_ENABLED=false python -m benchmark.draft_profile ../training.jsonl ../screened.json --validation ../validation.jsonl --required-forms
```

The optional exact-route screen deduplicates each window by complete record and disregards validation records already used for training. A route needs at least 100 distinct training examples, 25 additional checks, at least one observed parameter and no validation mismatches. Unsupported routes are dropped. An empty result fails without creating a file. This mode cannot be combined with structured templates. Review the resulting draft privately. The filters cannot prove a field will always be present or numeric.

### WAF Data v2

[puyang2025's WAF Data v2](https://huggingface.co/datasets/puyang2025/waf_data_v2/tree/b035dc17f875f1f732c10654709abed66a4e9742) provides normal and anomalous request labels. An anomaly may be an irregular request. The publisher's labels are the comparison target and do not establish malicious intent. Download `eval.parquet`, `test.parquet` and `heldout.parquet` from that revision into a private directory outside the repository. Install `pyarrow==26.0.1` separately in the evaluation environment. No requests are transmitted.

```bash
ML_ENABLED=false WORDPRESS_BLOCKS=0 python -m benchmark.waf_data ../nw-eval/waf-v2
```

The evaluator checks each file digest, converts absolute HTTP(S) URLs to request targets and joins repeated headers. It excludes unsupported targets, malformed records, inputs above the field parser limit and records over 16,384 characters across columns. It removes conflicting development inputs, then partitions distinct normal inputs by a stable digest into development and validation groups. It freezes the resulting exact-route profile before testing. The comparison retains all existing rule blocks and simulates the additional constraints of `known_routes`. Unrecognized routes move to MONITOR. The distinct analysis drops inputs seen anywhere in development and within-split label conflicts, then counts each remaining visible request once. It cannot identify shared authors, time periods or overlapping source corpora.

[Aggregate replay](waf-data-v2.json) · The development screen retained 21 exact routes. No raw records or route drafts are included.

| Split | Scored | Excluded | Block precision | Anomaly recall | Normal rows blocked |
|---|---:|---:|---:|---:|---:|
| Test | 240,504 | 54 | 79.39% → 79.91% | 57.32% → 59.21% | 7,175 → 7,179 |
| Held out | 146,027 | 1,161 | 66.47% → 66.47% | 45.64% → 45.64% | 17,020 → 17,020 |

**Hold both.** On test, the profile would add 913 anomalous and four normal blocks with no losses. That tradeoff persisted after removing development overlap and conflicts. It added no held-out detections. The baseline blocked 23.61% of scored normal rows on the held-out split. The profile also increases monitoring on unknown routes. Inspect label quality and estimate review capacity on independent application traffic before considering any rollout. These retrospective results provide no basis for changing default enforcement.

### Detection checks on every push

Run `ML_ENABLED=false WORDPRESS_BLOCKS=1 python -m benchmark.regression` from the repository root. CI repeats the check with trained models. The [reviewed baseline](../tests/detection-baseline.json) pins verdicts and required rule IDs for 21 existing engine fixtures. Losing an expected rule fails even if another rule blocks the same request. The visitor checks also reject unexpected monitoring or blocking on 59 WordPress actions. Review every intentional baseline change separately. These checks cover fixed examples. They cannot estimate deployment accuracy.

For a full local comparison, add `--wordpress ../nw-eval` to the rules-only command with the pinned CSV described in [public applications](public-apps.md). This public replay is separate from CI. It checks class totals, positive and false-block counts against the recorded results and rejects any lost detection or added false block when comparing the two current policies. Aggregate counts alone cannot identify replacements across releases.

The separate WordPress CI job runs the clean-site and [extended store and editor checks](operations.md#wordpress-editor-and-store). It fails on an unexpected would-block, missing application response, lost shadow evidence or unsuccessful rollback.

### Private holdout

For a real pilot, freeze the policy and reserve a subsequent time interval from the intended app. Have reviewers label both allowed and denied traffic independently of NIGHTWATCH. Retain the natural class balance for precision, document sampling and redaction effects, and agree on acceptable false blocks and missed cases in advance. Never submit production secrets, personal identifiers or raw logs to GitHub.

Prepare an authorized, minimized UTF-8 JSON Lines file outside the repository with `label` (benign or malicious), `url` (relative path and optional query), and optional `method`, `body`, `headers`. Only the three header names above are accepted. The operator must remove sensitive values before evaluation. A monitor verdict counts as forwarded. Use separate files for earlier benign examples and the later mixed holdout. The draft command rejects positive labels, never overwrites an existing file and creates a private file on Unix. Paths and field names can contain identifiers. Inspect the draft privately against the actual API specification. The evaluator simulates block mode offline and reports the default rules on the same requests. Replace the example budgets with thresholds chosen in advance.

```bash
ML_ENABLED=false python -m benchmark.draft_profile ../trusted.jsonl ../draft.json --structured
# Review and freeze the draft before examining the holdout.
ML_ENABLED=false python -m benchmark.field_validation --labelled ../holdout.jsonl --profile ../draft.json --max-false-rate 0.01 --min-recall 0.50
```

### Measuring false blocks

With `--profile`, the private evaluator scores both the default rules and the proposed profile on exactly the same records. Its top-level figures describe the profile. The `baseline` section gives the default rules. Only BLOCK counts as positive. Read `confusion.fp` as the number of benign requests blocked. The report also separates benign monitoring volume, false blocks per 10,000 benign requests, precision, recall and balanced accuracy.

To apply an offline screen, pass both `--max-false-rate` and `--min-recall` as fractions chosen before evaluation. A candidate must improve recall, keep the upper false-block bound within budget and meet the minimum lower recall bound. The two-sided 95% Wilson intervals assume independent observations. Repeated requests and common sessions can make them optimistic. A result of `review` invites manual review only. Neither outcome changes the live policy.

## Application profile

High and critical rule scores now set a floor for ML-assisted decisions. On the earlier test split the bundled models now block 147/1,000 anomalies, up from 101. The rules alone still block 147. Adding the application profile in block mode raises that to 748. Each mode blocked zero of 1,000 normal samples.

Run `python -m benchmark.profile_check data/evaluation` after the setup below. This comparison fits the profile only on the 36,000 normal training rows and freezes it. A further disjoint sample of 5,000 normal and 5,000 anomalous records excludes all three original 1,000-row partitions. Rules alone and rules with the bundled models each blocked 762 anomalies. The rules with a profile blocked 3,721 (74.42%) and forwarded 1,279. All three modes had zero normal blocks. The earlier research candidate is excluded because its training pool included records from the additional sample.

These are generated requests from the same application family. A new route can be a legitimate release. This measures anomaly recall on a known application and says little about a different site. Zero observed false blocks does not guarantee zero in service.

### Configure a profile

Set `ROUTE_PROFILE` to a private read-only JSON file in the WAF process and restart the workers. No profile is active by default. The format for a service with exactly two endpoints looks like this.

```json
{
  "GET /": {"limits": {}, "numeric": []},
  "GET /items": {"limits": {"query.page": 1, "query.category": 3}, "numeric": ["query.page"]}
}
```

Start with `PROFILE_MODE=monitor`. Unknown method/path pairs, unknown keys, excess occurrences and non-decimal values for numeric keys produce PROFILE findings. Independent rule blocks remain active. Only use `PROFILE_MODE=block` with an approved complete contract and measured review volume. Revert to monitor and restart to disable profile enforcement. Inputs are limited to 128 fields per query or URL-encoded form. Use the prefix `form.` for form fields. For opt-in identifier slots and required top-level JSON fields, see [structured profiles](public-apps.md#structured-profiles).

To draft a profile offline, call `core.profile.learn(trusted_requests)` with known-good request dictionaries and serialize its return value as JSON. It stores exact paths, names, repetition limits and numeric constraints for fields with at least 50 all-digit observations. Review the file privately because paths can contain identifiers. Production traffic never updates a running policy.

## Historical classification and cost at f2d5c19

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

The command prints aggregate JSON after progress messages. Use revision `f2d5c19` to reproduce the historical table before the scoring change. The recorded timings came from one local macOS ARM64 run and will vary. Keep the default count and seeds for comparisons. Use the [operations guide](operations.md) for the separate end-to-end proxy measurement.
