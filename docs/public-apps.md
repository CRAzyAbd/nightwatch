# Labelled application validation

## Final results

The structured profile qualifies for further review on VAmPI only. Keep live enforcement off. The default policy remains unchanged. These are results for specific public captures and labeling methods. The complete [aggregate JSON](labelled-results.json) includes uncertainty intervals, class counts and reasons for holding each profile.

| Application | Policy | Blocked positives | Recall | Blocked benign | False-block rate | Balanced accuracy |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| VAmPI | Default rules | 1,723 / 4,356 | 39.55% | 0 / 2,002 | 0.00% | 69.78% |
| VAmPI | Exact profile | 3,017 / 4,356 | 69.26% | 824 / 2,002 | 41.16% | 64.05% |
| VAmPI | Structured profile | 3,238 / 4,356 | 74.33% | 0 / 2,002 | 0.00% | 87.17% |
| crAPI | Default rules | 0 / 389 | 0.00% | 0 / 180 | 0.00% | 50.00% |
| crAPI | Exact profile | 87 / 389 | 22.37% | 0 / 180 | 0.00% | 61.18% |
| crAPI | Structured profile | 186 / 389 | 47.81% | 0 / 180 | 0.00% | 73.91% |
| WordPress | Default rules | 18,219 / 33,697 | 54.07% | 1,076 / 21,309 | 5.05% | 74.51% |
| WordPress | Exact profile | 32,447 / 33,697 | 96.29% | 15,153 / 21,309 | 71.11% | 62.59% |
| WordPress | Structured profile | 32,447 / 33,697 | 96.29% | 15,078 / 21,309 | 70.76% | 62.77% |

- **VAmPI · review.** Compared with exact matching, the structured profile avoided all 824 observed false blocks and blocked 221 additional positive requests. Its upper false-block bound is 0.19% and lower recall bound is 73.02%. This remains lab evidence.
- **crAPI · hold.** The structured profile detected 99 more positive requests than exact matching. With just 180 benign requests the upper false-block bound is 2.09% despite zero observed mistakes. The lower recall bound is 42.90%. Two hundred positive occurrences repeat an input seen in benign training.
- **WordPress · hold.** The default rules had higher balanced accuracy. Of the 15,078 structured-profile false blocks, 1,076 were already blocked by rules, 13,987 came from unknown routes and 15 came from new fields. In a later benign-only window, both profiles blocked 220 of 357,808 requests while rules blocked zero. That window contains only 116 distinct inputs. The changing mix is a reason to keep monitoring over time.

### WordPress replay with incomplete route coverage

For a reviewed partial inventory, set `ROUTE_PROFILE` to the structured profile file and `PROFILE_MODE=known_routes`. Unknown method/path pairs generate MONITOR findings. Listed routes still enforce field, type and repetition constraints. The 128-field parser cap and independent rule blocks remain in force. Default behavior is unchanged.

This is a retrospective comparison on previously examined samples. [Full replay](wordpress-replay.json) includes both splits and distinct-input sensitivity. Run the commands below and select the `wordpress` key from each JSON output.

| Sample | Policy | Benign blocked | Benign monitored | Positive block recall |
| --- | --- | ---: | ---: | ---: |
| July 18 | Rules | 34.86% | 0% | 66.67% |
| July 18 | Strict structured | 75.56% | 0% | 95.10% |
| July 18 | Known routes | 35.29% | 40.27% | 67.33% |
| July 19 | Rules | 5.05% | 0% | 54.07% |
| July 19 | Strict structured | 70.76% | 0% | 96.29% |
| July 19 | Known routes | 5.12% | 65.64% | 54.31% |

**Hold enforcement.** On July 19 the change moved 13,987 benign and 14,145 positive requests from BLOCK to MONITOR. It added 83 positive blocks and 15 false blocks over rules alone. The later benign window had zero blocks under known routes. Both mixed days exceed the 1% false-block budget even with rules alone. Review label conflicts and obtain fresh application labels before considering exceptions. No paths or rule IDs are exempted.

### Required form fields

The optional `--required-forms` draft flag adds a `required_form` list for form keys present on every request to the route after at least 30 observations. Review each list against the application. Presence permits empty values. Fields must occur in a URL-encoded body, so only use this for routes that require that format. A missing key adds a `PROFILE_FORM_REQUIRED` finding. Existing rules and profile checks stay active. Leave this disabled for routes that accept alternate representations.

```bash
ML_ENABLED=false python -m benchmark.draft_profile ../trusted.jsonl ../proposed.json --structured --required-forms
ML_ENABLED=false python -m benchmark.precision ../holdout.jsonl ../proposed.json --baseline ../current.json
```

**Retrospective WordPress replay.** Both policies use structured `known_routes` fitted on July 17. The candidate adds required keys on three routes. This choice used July 18 development results. July 19 was examined in earlier work. Neither is a fresh deployment holdout.

| Day | Precision before → after | Recall before → after | Extra positives | Benign blocks before and after |
| --- | ---: | ---: | ---: | ---: |
| July 18 | 83.2987% → 83.3203% | 67.3303% → 67.4349% | 274 | 35,361 / 100,197 |
| July 19 | 94.3743% → 94.3792% | 54.3134% → 54.3639% | 17 | 1,091 / 21,309 |

No previously blocked positive was lost. No new benign record was blocked. The additional detections include 266 and 17 distinct unseen inputs respectively after removing label conflicts. There were zero blocks on the 357,808 later benign records. Neither API dataset generated a required form constraint and both retained identical decisions. Keep the structured policy comparison above separate from this partial-profile comparison.

**Hold enforcement.** Precision improved slightly because more positives were detected. False-block rates still exceed 1%. See the [paired results](form-replay.json) for the denominators, Wilson intervals and budget checks. Repeat with the public files described below and run each split separately.

```bash
ML_ENABLED=false python -m benchmark.form_replay ../nw-eval --split development
ML_ENABLED=false python -m benchmark.form_replay ../nw-eval --split test
```

### Which rules blocked legitimate traffic?

The [rule report](rule-attribution.json) groups each blocked request by its full set of independently blocking findings. A three-rule match counts once. Advisory findings such as an unfamiliar route in partial mode do not get credit for the block. The reference is the July 17 structured profile with required form fields in `known_routes` mode.

| July 19 blocking group | Labelled benign | Labelled positive |
| --- | ---: | ---: |
| Template expression alone | 584 | 454 |
| Sensitive path alone | 264 | 171 |
| SQL comment alone | 109 | 2,051 |
| SQL comment and timing | 42 | 469 |
| Unrecognized field alone | 15 | 83 |

The five rows cover 1,014 of 1,091 benign blocks. Of all benign blocks, 135 occurrences share the same visible request with a positive record, including 134 in the first row. Keep these in the comparison. On July 18 the largest group instead joined command and sensitive path findings, with 17,888 benign and 1,734 positive records. Blanket exceptions would lose detections. These counts describe published labels, not proof of the intent behind an individual request.

```bash
ML_ENABLED=false python -m benchmark.attribution --wordpress ../nw-eval
ML_ENABLED=false python -m benchmark.attribution --labelled ../holdout.jsonl --profile ../current.json
```

The private command uses the [minimized record format](evaluation.md#private-holdout) and streams counts without storing request contents. It omits cross-label conflict analysis. Omit the profile for rules only. Never commit private input files.

### Reviewing single query flags

On a reviewed read-only resource, a single query flag such as `?preview` can be legitimate. Add `"review_bare_flag": true` only to an exact GET profile on which **any** such flag is acceptable for review. Never enable it on routes where bare keys trigger actions. Drafts and existing policies leave it off.

In partial mode the engine reports `PROFILE_BARE_FLAG` and monitors an unrecognized single flag consisting of 1–32 ASCII letters, digits, underscores or hyphens. Requests with values, encodings, extra keys or bodies retain the normal field checks. Numeric constraints on known fields, independent rules and strict block mode still enforce.

| Retrospective replay | False blocks before → after | Precision before → after | Recall unchanged |
| --- | ---: | ---: | ---: |
| July 18 | 35,361 → 35,181 | 83.3203% → 83.3911% | 67.4349% |
| July 19 | 1,091 → 1,085 | 94.3792% → 94.4084% | 54.3639% |

[Paired results](flag-replay.json) compare the required-form baseline with a hypothetical policy on non-directory GET resources excluding common script extensions. Both days informed this design. The experiment moved 186 benign blocks to monitoring, involving 143 and 6 distinct inputs respectively. It added no false blocks and lost no positive blocks. The remaining false-block rates of 35.11% and 5.09% exceed budget. Resource names alone cannot establish safety. No routes were published. Repeat with `ML_ENABLED=false python -m benchmark.flag_replay ../nw-eval --split test` and substitute `development` for July 18.

### Repeated requests and conflicting labels

The main results include every scoreable record. A second analysis counts each distinct input once, excluding inputs previously seen during fitting and those assigned both labels in the mixed holdout. There were 520 conflicting inputs on WordPress, one on crAPI and zero on VAmPI. Different labels can reflect original context absent from the four input fields.

| Application | Structured profile positives blocked | Benign blocked |
| --- | ---: | ---: |
| VAmPI | 2,098 / 2,707 | 0 / 1,258 |
| crAPI | 185 / 188 | 0 / 60 |
| WordPress | 27,413 / 27,737 | 10,928 / 11,156 |

The large change in crAPI recall illustrates sensitivity to repeated traffic. Do not select a deployment policy using this secondary analysis. The scoring policy was frozen at `6ec3d2b` before testing. Repeating the measurement with the distinct-input analysis reproduced all nine primary confusion matrices.

## Reproduce offline

The evaluator reads two public datasets without executing code from their archives or sending traffic. Keep the files in a private directory outside the repository. Only aggregate results belong in Git.

- Download the original [SR-BH 2020 multi-label CSV](https://doi.org/10.7910/DVN/OGOIXX), Harvard Dataverse file 6319496, by Tomás Sureda Riera and colleagues, as `srbh.csv`. The authors reviewed and corrected labels derived from ModSecurity on a WordPress honeypot. Treat normal as the published label, not an independent guarantee of safety.
- Download `testbed_corpus.tar.gz` from the [frozen v1.0.0 testbed release](https://github.com/aziz-abibulaiev/web-attack-detector/releases/tag/v1.0.0). The [capture description](https://github.com/aziz-abibulaiev/web-attack-detector#datasets) explains the campaign labels. These describe source and time windows, so a request can be ordinary even within a positive campaign. crAPI and VAmPI are laboratory applications.

Run in the project's Python 3.12 virtual environment. PyArrow is only needed for this comparison. Both files are pinned by SHA-256 in [the reader](../benchmark/public_apps.py).

```bash
python -m pip install pyarrow==26.0.1
ML_ENABLED=false python -m benchmark.public_apps ../evaluation --split development
ML_ENABLED=false python -m benchmark.public_apps ../evaluation --split test
```

## Evaluation protocol

- Fit each profile using only earlier benign requests from that application. Never train on labels from the scoring window. Keep default rule results separate. Use method, raw target, content type and body. Exclude IPs, user agents, cookies, other headers, responses and tool metadata. Disable ML and drift. Forwarded MONITOR verdicts count as negatives.
- For WordPress, use July 17 benign traffic for fitting, July 18 for development and July 19 for the final mixed test. July 20–29 is a separate benign-only drift window. Omit November, absent timestamps and targets that do not start with a slash. Read the original file as supplied. The CSV contains 907,815 data rows, one more than the catalog description. Column `000 - Normal` supplies the binary label.
- For each lab app, order benign traffic by capture time and take the first 60% for fitting, next 20% for development and last 20% for test. Positive campaigns are later in the capture. Assign their exact input groups by a deterministic SHA-256 split so repeated positive inputs stay together.
- Score identical requests once per label and weight by frequency. Preserve conflicting labels. Count input pairs with both labels and report how many occurrences repeat benign training inputs. These are request-weighted estimates with repeated templates. Confidence intervals are descriptive and cannot correct systematic labeling errors.
- For an illustrative offline screen, require the upper 95% Wilson bound on false blocks to be at most 1%, the lower bound on recall to reach 50%, and recall to increase over the default rules. These thresholds were chosen before the final test. Replace them with an application owner's operational requirements for any real release. A passing screen still requires manual review.

## Structured profiles

The candidate checks a new identifier against a route template and validates the top-level JSON object on sufficiently consistent routes. It never lowers a rule score. Exact matching remains the default when drafting a profile with `core.profile.learn`. Pass `structured=True` only when preparing an API contract for review.

- A template is proposed after at least 50 benign observations and 20 distinct paths differing in one segment. The reserved key prefix is `@`. An example is `@PUT /catalog/{id}/price`. The slot accepts 1–64 ASCII letters, digits, underscores or hyphens, with at least one digit. Exact routes take precedence. Ambiguous template matches fall back to an unknown route. Templates apply only to keys of at most 2,048 characters and 16 path segments.
- For a route with at least 30 observations, every training body must be a JSON object with the matching media type. The draft keeps field names, permitted types and the intersection of required names. Review these fields against the actual API specification. Nested contents, business rules and authorization are outside its scope.
- Review every proposed slot. A slot can accept unobserved identifiers and an unseen field can be legitimate. Leave `PROFILE_MODE=monitor` during evaluation. Existing independent rules still enforce blocks.

## Development findings

Exact matching blocked 75,708 of 100,197 normal-labelled WordPress requests, 845 of 2,002 benign VAmPI requests and none of 180 benign crAPI requests. Rules alone blocked 34,926, zero and zero respectively. The two API results make it important to distinguish stable endpoints from paths containing variable identifiers. Do not suppress a rule simply because a honeypot label disagrees.

## Numeric ensemble compared with rules

The [offline comparison](portable-evaluation.json) holds the generated 406-row model fixed. It uses the public application and WAF Data v2 test partitions already examined during earlier work. They are independent of the synthetic training generator, but are no longer blind holdouts. No application profiles or optional WordPress rules were active.

| Application | Benign blocked | Positive blocked | Benign ML reviews | Positive ML reviews |
| --- | ---: | ---: | ---: | ---: |
| crAPI | 0 / 69 | 0 / 188 | 5 | 86 |
| VAmPI | 0 / 1,292 | 844 / 2,000 | 1,236 | 745 |
| WAF Data v2 | 82 / 2,000 | 1,192 / 2,000 | 15 | 54 |
| WordPress | 136 / 2,000 | 1,058 / 2,000 | 1,864 | 942 |

Both modes blocked the same inputs in all four comparisons. Review signals are advisory. Their volume makes the current model unsuitable for automatic promotion. The rules-only system also missed every sampled positive on crAPI. Validate application policies independently before enforcing them.

The harness hashes the parsed request, deduplicates within each source and removes inputs assigned both labels. It selects up to 2,000 per class in digest order. This weights distinct examples differently from traffic totals. The proportions do not estimate live prevalence. The aggregate report includes conflicts, parser exclusions, model digest, paired block changes and Wilson intervals. Repeated templates can make intervals optimistic. Source labels include anomalies that may be harmless.

Use the local archives described above plus [WAF Data v2](evaluation.md) in a subdirectory named `waf-v2`. With PyArrow installed, pass a private copy of the offline trainer's numeric export and run the following from a clean checkout. Any fallback to rules in the hybrid pass fails the run. No captured requests are sent.

```bash
ML_ENABLED=false python -m benchmark.portable /path/to/archives /path/to/ensemble.json
```

## Explicitly closed API inventories

In a partial `known_routes` profile, an operator can require a complete route list under a reviewed method and path prefix. Unlisted requests there produce `PROFILE_UNLISTED`. Unknown methods and sibling paths retain the usual monitor behavior. Listed routes still apply their query, JSON and form constraints. Start with `monitor` and verify new application versions before publishing a policy.

```json
{
  "!GET /catalog/api": {"closed": true},
  "GET /catalog/api/items": {"limits": {"query.page": 1}, "numeric": ["query.page"]}
}
```

A prefix must have a listed child for that method. Matching uses the literal path at a segment boundary, including the prefix itself, with at most eight segments and 32 closed inventories per profile. Treat ambiguous URL normalization at ingress separately. Application authorization remains essential.

[crAPI replay](api-inventory.json) fits ten routes from 539 benign training rows. It closes GET inventories only under the identity, community and workshop API prefixes in this offline experiment. Of 389 positive test records the partial profile blocked 99 and the scoped profile blocked 186. Both blocked zero of 180 benign records. After deduplication and removing one conflicting input, rules alone blocked 0/188 positives, partial profiles 99/188 and scoped profiles 185/188. Zero of 69 distinct benign requests were blocked. This matches the earlier strict policy on these examples while leaving other paths in monitor mode. The results do not establish universal API coverage. Repeated records matter and the benign sample is too small to clear the 1% false-block budget. No profile was deployed.

Run `ML_ENABLED=false python -m benchmark.api_inventory ../nw-eval` with the pinned testbed archive. The development and test partitions have been examined previously.

## Offline advisory calibration

Run `ML_ENABLED=false python -m benchmark.calibrate ../nw-eval ../ml-evaluate/ensemble.json` in the training environment with the pinned public corpora and the original portable bundle. The [aggregate comparison](calibration.json) uses rules alone to determine review eligibility, with no route profile or optional WordPress features. Reviews require a rule miss and a score of at least 0.85. They do not block requests.

Within each application and class, take the first distinct, nonconflicting request hashes (3,000 development, 2,000 test). Development uses the lab development partition, July 18 SR-BH and WAF Data v2 eval. Remove 4,573 development rows sharing a feature vector with the evaluation set regardless of label. Collapse duplicate vectors and exclude 37 conflicting vectors. Split the remainder by label with seed 42. Fit the scaler and all three models on 8,145 vectors, then fit a logistic mapping of their weighted score on 2,715 separate vectors. Models stay in memory. The test inputs are the previously examined portable benchmark sample. Its composition affects the exclusions and does not represent production prevalence.

| Model | Benign reviews | Positive reviews | Brier score on all 11,549 inputs |
| --- | ---: | ---: | ---: |
| Original bundle | 3,120 | 1,827 | 0.38311 |
| Retrained | 30 | 1,403 | 0.11096 |
| Retrained with sigmoid | 668 | 2,058 | 0.12907 |

**Hold both candidates.** Lower Brier scores indicate lower mean squared probability error. The sigmoid increased this error relative to raw retraining. It raised crAPI positive reviews from 86 to 187 of 188 and reduced benign reviews from five to three. On WordPress it reduced benign reviews from 1,864 to 62 but retained only 236 of 942 eligible positives. On WAF Data v2 benign reviews rose from 15 to 102. Aggregate improvements hide these regressions. Recheck per application on independently labeled shadow traffic before any rollout.

### Check individual advisory changes

Append `--require calibrated --budget 0.01` (or `--require retrained`) to return exit status 1 if any application fails. The default experimental budget applies to **eligible benign reviews** and is separate from the false-block budget. Each application needs at least one positive review, fewer benign reviews, no newly reviewed benign input, no lost positive review and a 95% Wilson upper bound within budget. Intervals assume independent samples and are descriptive on this curated corpus. Passing is only a screening result.

The calibrated crAPI candidate gained 101 positive reviews and lost none, but three benign reviews out of 69 exceed this budget. The raw crAPI candidate lost three existing positive reviews despite its net gain. WordPress lost 706 positive reviews with the calibrated model. Neither model clears the screen.

## Portable inference latency

`ML_ENABLED=false python -m benchmark.inference ../ml-evaluate/ensemble.json --workers 6 --rounds 500` compares reference and grouped traversal on the same vectors. Six local processes each warm up for two rounds, then time both versions on 59 synthetic WordPress visitor inputs per round, alternating order. The timer covers model probabilities only. Feature extraction, request handling, storage, model loading and network I/O are outside this measurement.

Across [three runs](inference.json) of 177,000 pairs each, p99 fell from 179–181 µs to 156–159 µs. All three probabilities matched exactly in every pair and in a separate pass over the 11,549 public inputs. Adjacent XGBoost trees with identical splits share a path. Leaf contributions still accumulate individually in original order with single-precision rounding. The benefit depends on tree structure and CPU load.

## WordPress advisory recovery

Run `ML_ENABLED=false python -m benchmark.recovery ../nw-eval ../ml-evaluate/ensemble.json` in the offline training environment. [Aggregate results](wordpress-recovery.json) use the same 4,000 July 19 inputs as the earlier calibration experiment. The original model reviewed every rule miss. The calibrated candidate retained 236 of 942 positive reviews with 62 benign reviews.

The additional WordPress classifier uses hashed character sequences of length three to five from the visible request. On July 18, remove conflicting inputs, take up to 6,000 distinct inputs per class by hash, then exclude 84 exact overlaps with the evaluation sample. Fit balanced logistic regression on 8,937 records and reserve 2,979 for threshold selection. Similar templates may still cross days. The classifier and text stay in memory.

Keep every calibrated review. Add scores at or above the lowest calibration positive to the full queue. Prioritize the calibrated reviews and additional scores of at least 0.5 within that queue.

| Queue | Positive | Benign | Recovered positives |
| --- | ---: | ---: | ---: |
| Priority | 648 | 866 | 412 |
| Remaining | 294 | 994 | 294 |
| Total | 942 | 1,860 | 706 |

**Hold deployment.** The full queue recovered every lost positive here but saved only four benign reviews versus the original model. The priority queue leaves 294 positives for later review. These counts describe a previously examined, class-capped public sample. No model, queue or block policy changed in the running proxy.

## crAPI repeat coverage

Run `ML_ENABLED=false python -m benchmark.api_coverage ../nw-eval`. The [coverage report](api-coverage.json) attributes 200 of 203 missed test positives to **one input with both labels**. The method, URL, body and media type available to the benchmark are identical. A deterministic rule on those fields alone cannot distinguish the labels. Three other positive records remain unexplained.

The offline detector counts occurrences of each identical input in the previous 60 seconds including the current row, excluding the left boundary. The maximum in the 539 benign fit rows is 60. Above that count, otherwise forwarded requests go to a simulated review queue. This comparison uses no source, identity or campaign fields. Labels contribute only to scoring after the benign fit. No new blocks are issued.

| Replay | Positive blocks | Additional positive reviews | Positive misses after review | Benign reviews |
| --- | ---: | ---: | ---: | ---: |
| Development | 214 | 0 | 3 | 0 / 180 |
| Test | 186 | 140 | 63 | 0 / 180 |
| Combined, including fit | 400 | 140 | 66 | 4 / 899 |

The 140 positive reviews are repeated observations of one input. The combined replay restores traffic omitted by the partitions and demonstrates that benign bursts can trigger the signal. It is a sensitivity check, with training overlap. Keep this evaluation offline. Real applications need independent labels and server-side authorization evidence before interpreting repetition as abuse.

## Application-specific priority thresholds

Run `ML_ENABLED=false python -m benchmark.priority ../nw-eval ../ml-evaluate/ensemble.json` with the original numeric bundle. [Priority results](priority.json) preserve the full advisory queue. On each development partition, sample up to 3,000 distinct nonconflicting inputs per class and exclude exact matches with the selected test requests. Restrict scoring to rule misses. Select the lowest four-decimal cutoff at or above 0.85 with a positive review and a Wilson 95% upper bound at most 1% on the fraction of eligible benign requests prioritized. Freeze it before evaluating the existing 2,000-per-class test sample. Reject thresholds that lose all positive priority cases or exceed the test budget.

| Application | Cutoff | Positive priority / reviews | Benign priority / rule misses | Result |
| --- | ---: | ---: | ---: | --- |
| WordPress | 0.9963 | 0 / 942 | 0 / 1,864 | No test positives |
| crAPI | None | 0 / 86 | 0 / 69 | Insufficient development evidence |
| VAmPI | 0.9239 | 370 / 745 | 4 / 1,292 | Screen passed |
| WAF Data v2 | 0.8500 | 54 / 54 | 15 / 1,918 | Upper bound 1.29% |

Only VAmPI cleared this offline screen. Independent shadow validation is still needed. Ties are kept together and unprioritized cases remain in the regular queue. The priority budget is an experimental operator workload assumption. It says nothing about blocking safety.

## Later WordPress review volume

Run `ML_ENABLED=false python -m benchmark.wordpress_drift ../nw-eval ../ml-evaluate/ensemble.json`. This [July 20–29 sensitivity check](wordpress-drift.json) appends the later benign-only sample for prediction after the original training exclusions. It verifies that the reference bundle and July 19 paired recovery counts still match. Training and thresholds use the original procedure. All later inputs were rule misses.

| Counting method | Inputs | Calibrated reviews | Priority reviews | Full recovery reviews |
| --- | ---: | ---: | ---: | ---: |
| All records | 357,808 | 305,576 | 307,797 | 357,808 |
| Distinct inputs | 116 | 6 | 8 | 116 |
| Distinct inputs absent from earlier partitions | 11 | 0 | 0 | 11 |

Only eight distinct inputs reached priority, yet they represented 86% of records. Counting distinct cases alone would substantially understate operator volume. This window has no positive labels and cannot measure recall. Keep recovery offline.

## Advisory grouping replay

Run `ML_ENABLED=false python -m benchmark.alert_volume ../nw-eval ../ml-evaluate/ensemble.json` in the training environment. This offline check uses the original portable bundle and July 20–29 benign SR-BH records. Scoring uses the same visible fields as the earlier evaluation. Recorded time and source equality inform grouping only. The benchmark retains source ordinals in memory and emits counts only.

On [7,157 non-overlapping pages](alert-volume.json) of up to 50 records, the original model produced 357,808 advisories. The five-minute groups displayed 35,446 rows and folded 322,362 observations (90.1%). Each member ID appeared exactly once. This static replay approximates successive full dashboard pages. The live dashboard refreshes its most recent 50 records and can revisit earlier events. The result measures fewer initial rows on repetitive traffic. It gives no estimate of time saved, recall or false-positive reduction.

## Application-owned JSON values

A reviewed route policy can constrain a public string option or a top-level integer field. For example, a catalog service that accepts only two currency codes and whole minor units in a documented range can use this contract.

```json
{
  "@PUT /catalog/{id}/price": {
    "limits": {},
    "numeric": [],
    "json": {
      "fields": {"currency": ["string"], "price": ["number"]},
      "required": ["price"],
      "enum": {"currency": ["USD", "EUR"]},
      "integer_range": {"price": [0, 5000]}
    }
  }
}
```

The optional currency must match exactly when present. The price must be a JSON integer, including either boundary. A decimal literal such as `3.0` fails this integer contract. Constraints apply only to declared fields with a single compatible type. Each section allows up to 32 fields. Each enum allows 1–32 unique public tokens of up to 64 ASCII letters, digits, underscores, hyphens or dots. Integer bounds must be between −9,007,199,254,740,991 and 9,007,199,254,740,991.

Use application documentation and the owner’s approval to set these values. Never include credentials, personal data or per-user permissions. Traffic learning retains types and names only. Start in monitor mode, inspect `PROFILE_JSON_ENUM` and `PROFILE_JSON_RANGE` in shadow, and verify supported clients before enforcing. The backend remains responsible for authorization and business rules. This synthetic example does not change the published crAPI replay figures.

### Mixed-label advisory replay

Run the [advisory replay](#advisory-grouping-replay) with `--mixed` to evaluate the July 19 test partition. Labels enter only after grouping. [The replay](alert-mixed.json) reconciled all 35,711 advisory IDs from 55,006 requests across 1,101 pages. Grouping showed 29,096 rows, an 18.5% reduction. Of 15,478 positive advisories, 14,238 were first rows and 1,240 were additional members. There were 420 groups with both labels. A benign first row represented 269 additional positive observations. These are advisory counts for the original bundle, independent of blocking performance.

An operator cannot infer a group's disposition from its first member. Inspect each alert before making a decision. This replay measures a display risk on public data. Real application traffic may have a different mix of inputs, labels and repetition.

## Later WordPress window and API checks

Run `ML_ENABLED=false python -m benchmark.later_validation ../nw-eval` with the verified SR-BH
CSV and testbed archive described above. The November 2020 rows were excluded from earlier July
comparisons. Fit the structured policy with required form fields on July 17 normal traffic and
enforce constraints only on known routes. Compare the full visible input (method, URL, body and
media type) against every scoreable July input.

Both rules and the July policy forwarded all 4,665 November normal records. All repeated earlier
inputs. The July policy caught the only positive, which rules alone missed. There is too little
new traffic to establish generalization. Keep the July false-block finding open.

The existing crAPI split still gives 186 of 389 positives and zero of 180 benign blocks.
The new synthetic cart contract accepted 50 valid combinations and blocked 94 invalid values.
All 120 synthetic WordPress searches passed. The synthetic checks measure contract behavior.
Independent application labels and a later mixed sample are still needed for enforcement.
[Aggregate counts](later-validation.json)

## Comparing five model families

Run `ML_ENABLED=false python -m benchmark.model_search ../nw-eval` with the training dependencies,
PyArrow and the same public files used by the portable evaluation. The comparison caps distinct
inputs per class and application at 2,000 during development and 1,500 for testing. It removes
conflicting inputs, reserves each test vector from development and uses one consistent example
per original feature vector for both arms. Five stratified folds tune each model on 7,611
development vectors with scaling inside each fold. The extra eight measurements summarize
punctuation counts, character mix, vocabulary of characters and word count.

| Model | Inputs | Development F1 | Test F1 | Benign reviews | Positive reviews |
| --- | ---: | ---: | ---: | ---: | ---: |
| LogisticRegression | 30 | 0.8579 | 0.7908 | 34 | 588 |
| GaussianNB | 30 | 0.5544 | 0.5691 | 90 | 370 |
| DecisionTreeClassifier | 30 | 0.9006 | 0.8333 | 453 | 1402 |
| RandomForestClassifier | 30 | 0.9209 | 0.8276 | 558 | 1466 |
| ExtraTreesClassifier | 30 | 0.9194 | 0.8359 | 599 | 1557 |
| LogisticRegression | 38 | 0.8520 | 0.7522 | 17 | 526 |
| GaussianNB | 38 | 0.5845 | 0.5835 | 94 | 524 |
| DecisionTreeClassifier | 38 | 0.9196 | 0.8803 | 399 | 1780 |
| RandomForestClassifier | 38 | 0.9520 | 0.8603 | 85 | 1492 |
| ExtraTreesClassifier | 38 | 0.9524 | 0.8823 | 94 | 1547 |

F1 measures classification at 0.5. Reviews require a score of at least 0.85 on a request
without a rule match. The development winner, Extra Trees with 38 inputs, scored 0.88235
on 9,049 previously studied public test inputs. It flagged 63 benign WordPress requests
for review out of 1,500 benign inputs, exceeding the 1% review budget. Keep this candidate
offline. These results describe individual classifiers. The deployed engine uses its own
rule and policy logic. Batch timings exclude feature extraction and can vary by host.
[Per-application confusion matrices, timing and settings](model-search.json)

## Selective scoring and prediction cache trial

Run `ML_ENABLED=false python -m benchmark.scoring_trial ../nw-eval ../ml-evaluate/ensemble.json`
with the portable export used for evaluation. The offline trial compares full scoring,
skipping predictions on strong blocking rules, caching 256 numeric input vectors and using
both optimizations. Each application gets a cold cache per window. The second window reverses
the four strategies. The inputs are distinct and ordered by label and digest. Timing covers
one process running the engine with application profiles and drift recording disabled.

Across 3,257 inputs per window, combining the changes skipped 830 model calls and reused 753
predictions. All verdicts, matched rule IDs and review flags agreed. The combined strategy
changed 245 numeric risk scores because a skipped model contributes no evidence. Caching alone
preserved scores. Median WordPress engine time fell from 109 to 101 microseconds with both
changes. Keep both experiments offline until representative ordering, concurrent workers,
drift accounting and the meaning of missing predictions have been evaluated.
[Per-application windows and counts](scoring-trial.json)

## WordPress empty comment review

For a reviewed exact GET route ending in `/wp-comments-post.php`, a policy owner may add
`"review_empty_comment": true` alongside `limits` and `numeric`. Use only on endpoints
confirmed to ignore bodyless GET submissions. This moves unexpected fields to monitoring
in known-routes mode only for a blank comment followed by numeric parent and post IDs and
a short alphabetic submit label. Independent rules, invalid known fields, duplicate fields,
request bodies and strict mode retain enforcement.

Retrospective replay against the prior resource-flag candidate changed one benign block
to monitoring on July 19 (1,085 to 1,084 of 21,309). July 18 stayed at 35,181 false blocks.
No positive blocks were lost. Both days informed this test. The default configuration
keeps the option off. These rates still exceed the pilot budget.
Run `ML_ENABLED=false python -m benchmark.flag_replay ../nw-eval --empty-comment --split test`
and repeat with `development`. [Paired decisions](empty-comment.json)

## Short bursts on reviewed crAPI routes

A route owner can set `shadow_burst_limit` from 3 to 300 on an exact route. In shadow mode
the worker flags forwardable requests exceeding that many identical inputs in the last second,
excluding the left boundary. Inspect `nightwatch_shadow_route_bursts_total` or the optional
security event field `route_burst`. Each worker has a separate bounded window. Busy shared
inputs can combine unrelated visitors. Other controls can stop requests earlier.

The retrospective [crAPI replay](route-bursts.json) sets each threshold to the larger of three
and its benign training peak. The scoped policy blocked 186 of 389 positives. The extra signal
marked 197 of the 203 misses for review with zero of 180 benign requests flagged. These are
repeated observations. Six positives still passed without either signal. Several durations were
examined on this sample. This offline comparison assumes one worker and bypasses IP controls.
Run `ML_ENABLED=false python -m benchmark.api_coverage ../nw-eval --bursts`.

## Refining Extra Trees review priority

Run `ML_ENABLED=false python -m benchmark.extra_priority ../nw-eval`. The 38-input Extra
Trees model uses the same 7,611 development and 9,049 public test examples as the search.
Fit a priority cutoff on out-of-fold development scores using the existing 1% upper-bound
screen. Compare with a second approach that defers a review only when all 15 nearest
standardized development vectors are benign. Both keep every advisory available.

The 0.9376 cutoff reduced WordPress priority reviews of normal requests from 63 to 23,
but also deferred 50 of 123 positive reviews. The neighborhood check preserved all 123
and all 63 benign reviews. Both candidates stay offline. A candidate must reduce benign
work, meet the per-application budget, retain every positive review and have positive
support. [Per-application results and hold reasons](extra-priority.json)

## Cache qualification under concurrent workers

Run `ML_ENABLED=false python -m benchmark.cache_workers ../nw-eval ../ml-evaluate/ensemble.json`.
The replay orders each public API test partition and the first 4,000 July 19 WordPress records
by timestamp. It distributes them round-robin across one or four processes. Each application
and worker starts with a separate 256-entry numeric cache. Compare full and cached inference
with alternating order across workers. Every verdict, rule list, risk score, prediction,
review flag, drift sample count and final drift window must agree.

Each configuration checked 10,927 inputs. Cache hits fell from 5,638 to 3,829 across four
workers. Four-worker p95 engine time rose from 194.96 to 199.00 microseconds on WordPress
and 157.29 to 158.96 on crAPI. VAmPI fell from 135.75 to 133.00. These single-host timings
include rule evaluation. Keep caching experimental pending repeated deployment measurements.
[Counts, evictions and timing](cache-workers.json)

## WordPress read-only resources

After confirming an exact resource never accepts writes, an owner can use
`{"GET /theme/site.css":{"limits":{},"numeric":[],"read_only":true}}`.
POST, PUT, PATCH and DELETE at that path produce PROFILE_READ_ONLY, even with
a query string. Monitor mode reports the mismatch. Known-routes and block modes
would block it. GET field checks and HEAD and OPTIONS handling stay unchanged.
Conflicting write profiles, including matching templates, are rejected. Start in
shadow mode and verify actual editor, upload, cache and plugin workflows.

[Paired replay](wordpress-assets.json) compared the prior empty-comment candidate
against 7,743 exact asset paths from fitting with no listed write route. The extension
filter is an offline hypothesis only. The large draft exceeds the dashboard upload
limit. Do not infer read-only semantics from a suffix in deployment. July 18 added
115 positive blocks and July 19 added 104, with zero lost detections and zero new
benign blocks on either day. July 19 recall rose from 54.36% to 54.67%. The 1,084
existing false blocks remain. Both days informed this exploratory comparison.
Run `ML_ENABLED=false python -m benchmark.flag_replay ../nw-eval --assets --split test`
and repeat with `development`.

## crAPI shadow coverage across workers

Run `ML_ENABLED=false python -m benchmark.api_shadow ../nw-eval` for the
[aggregate replay](api-shadow.json). It uses the existing closed GET inventories and
one-second burst thresholds. It also tests an exploratory length signal on two
synthetic account routes with at least 50 benign fit samples. The range spans the
observed minimum and maximum email lengths plus a margin on each side equal to 25%
of the maximum rounded down. No values or profiles are exported. This is a test of
the synthetic generator's regularity. **Do not constrain real email addresses this way.**

| Simulated workers | Positive blocks | Burst only | Length only | Neither of these signals nor a block |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 186 | 197 | 3 | 3 |
| 2 | 186 | 194 | 3 | 6 |
| 4 | 186 | 188 | 3 | 12 |
| 8 | 186 | 176 | 3 | 24 |

Each test row accounts for 389 positives. Zero of the 180 benign records were blocked
or flagged by either signal. The development partition added three length reviews too.
Widening the margin to 50% erased all six length signals across the two partitions.
The combined replay includes fitting records. Both partitions informed exploration.
Real operators need independently labelled data and a review budget.

The simulator dispatches timestamp-ordered requests round-robin to independent bounded
windows, including blocked requests in worker assignment. It bypasses IP controls and
network scheduling. One conflicting input dominates burst counts. The report counts
overlap once and keeps review-only signals separate from **47.81% block recall**.

## WordPress rule locations

Run `ML_ENABLED=false python -m benchmark.wordpress_causes ../nw-eval`.
The [aggregate report](wordpress-causes.json) counts each blocked row once under
the asset candidate, separating overlapping blockers from a single rule and its
matching normalized input locations. Distinct counts are per label. Conflicts
count occurrences also seen under the opposite label in that split.

On July 19 the template rule alone matched paths on 574 benign and 402 positive
rows. Of the benign rows, 134 shared their visible input with a positive. Sensitive
paths alone contributed 264 benign and 171 positive rows. A proposed bare directory
flag exception would lose one positive on July 18. None of these exceptions shipped.
The public false-block count remains 1,084 of 21,309.

With WORDPRESS_BLOCKS enabled, the SQL comment rule now distinguishes the exact
default separator block from free text. Two previously blocked synthetic draft
shapes passed. The [isolated store](wordpress-separators.json) saved the mixed
draft unchanged, with 81 benign actions, zero would-blocks and one separate
malformed control correctly flagged. Reproduce with `python scripts/check_wordpress.py --shop`.

## Template and sensitive path context

Run `ML_ENABLED=false python -m benchmark.wordpress_causes ../nw-eval --context`.
The [context report](wordpress-context.json) uses the first normalized match per
rule, separates overlapping blocking rules and counts identical inputs with both
labels. NW-SSTI-001 distinguishes a single identifier placeholder from other
expressions. NW-PATH-002 distinguishes complete slash-delimited components from
names embedded within other text. A match can also originate in the query,
body, header or combined input. These labels appear in matched rules and the
optional security event's match_context field without captured text.

July 19 had 574 benign and 402 positive path expressions as sole blockers.
Complete sensitive components alone accounted for 264 benign and 169 positive
records. Embedded names alone accounted for two positives and zero benign
records on that day and 2,309 positives on July 18. Neither class justifies
a blanket exception. Both splits retained the prior block totals. A context
label is a clue for review, never a claim of intent or an enforcement exemption.

### Dotted template paths and editor blocks

The context replay above now separates a single terminal dotted identifier
from an embedded dotted expression and all other expressions. On July 19
terminal identifiers alone blocked 401 benign and 262 malicious requests.
Of those benign rows, 130 had identical visible inputs under both labels.
Embedded identifiers blocked 56 benign and 140 malicious rows. The other
117 benign rows warrant review. These retrospective groups do not establish
that a template path is safe. All 1,084 benign blocks remain in the public
benchmark. The context codes contain no captured text.

For reviewed WordPress origins, set both `WORDPRESS_BLOCKS=1` and
`WORDPRESS_PREFORMATTED=1` to recognize plain preformatted and verse
blocks with matching wrappers, no nested markup and up to 4,096 characters.
Both switches default off. Only structural markers are excluded from the
SQL comment check. Two previously blocked drafts were saved and read back
unchanged in [the isolated store](wordpress-preformatted.json). All 91
benign actions avoided a block, with 19 monitored. The malformed control
still produced a shadow block. Reproduce with
`python scripts/check_wordpress.py --shop`.

### Owner-defined JSON string lengths

An explicit JSON contract can now specify `"string_length":{"currency":[3,3]}`
alongside `fields` and `required`. Bounds are inclusive decoded Unicode code
points, not bytes. Optional fields may be absent. Only declared string
fields qualify. Up to 32 intervals are permitted with endpoints from 0
through 65,536. Learning never creates these constraints. Use documented
application limits and test in monitor mode before enforcement. A mismatch
produces `PROFILE_JSON_LENGTH`. Existing `shadow_string_lengths` remain
advisory and are never promoted automatically.

Run `python -m benchmark.api_lengths ../nw-eval` for the
[paired simulation](api-lengths.json). Applying the earlier exploratory
25% margin to the synthetic account fields added three positive blocks in
each split. Test recall went from 186 to 189 of 389 (48.59%), with zero
of 180 benign requests blocked. A 50% margin erased the gain. Both
partitions informed the experiment. These bounds reflect the generator,
not a valid email policy. No crAPI limits were installed or exported.
The baseline readiness assessment stays on hold.

### Structural ML features

Run `python -m benchmark.structure ../nw-eval` with the training dependencies
and public corpora. The [paired experiment](structure.json) adds 16 numeric
features describing path segments, query repetition, blank values, method
and JSON shape. The deployed portable model and its feature order are unchanged.
Each arm trains a fresh three-model ensemble on the same 8,145 rows,
reserving 2,715 for calibration. The comparison uses raw ensemble scores
on rule misses at the existing 0.85 review threshold. Both arms exclude
development vectors present in the selected test set and conflicting
development labels, using the original feature space for exclusions.

| Dataset | Positive reviews before → after | Benign reviews before → after |
| --- | ---: | ---: |
| WordPress | 129 → 191 | 12 → 22 |
| crAPI | 184 → 162 | 0 → 0 |
| VAmPI | 742 → 815 | 5 → 3 |
| WAF-v2 | 348 → 469 | 13 → 11 |

Brier loss improved in all four groups, but each lost individual positive
signals. An exploratory supplemental review at candidate score ≥0.99 and
baseline ≥0.50 retained all original reviews and added none. Both strategies
remain offline. No request data or model weights are exported.

### Contextual rule inspection and WordPress lists

The rule matcher now runs separately from scoring. Each regular expression
reports a bounded first-match location (path, query, body, combined or
header). The original query delimiter determines the boundary, even when
the path contains encoded punctuation. The [context replay](wordpress-context.json)
reassigned 136 development template matches from query to path. Test
counts were unchanged, including the 1,084 benign blocks. Rule-local
inspection views leave the input and independent checks intact.

For reviewed WordPress post routes, `WORDPRESS_BLOCKS=1` plus
`WORDPRESS_LISTS=1` recognizes exact unordered Gutenberg lists with
1–16 plain items of at most 1,024 characters each. Limit a post to 32
outer blocks and 64 total pairs including items. Only the SQL comment
rule omits the recognized structural markers. Text, other fields and
other rules stay in scope. Lists default off.

The [isolated store rehearsal](wordpress-lists.json) saved drafts with
1, 3 and 16 items and verified their contents on readback. All three
were previously blocked. None of 97 benign actions triggered a block,
22 were monitored, and the independent malformed control was flagged.

### Prior labels on WordPress false positives

Run `python -m benchmark.wordpress_precision DATA_DIR` with the pinned SR-BH
input. Of 1,084 benign blocks, 135 had the same visible request labeled
malicious on either day, 39 had only benign development observations, and
910 were new. The [rule breakdown](wordpress-precision.json) counts
occurrences, including overlaps as separate rule sets. Prior labels alone
are insufficient to exempt a request. On a reviewed exact WordPress XML-RPC
GET route, an owner may set `review_rsd: true` to monitor a literal bodyless
RSD discovery query in known-routes mode. Other fields and independent rules
retain their existing handling. The published benchmark uses its original policy.

The [paired RSD replay](wordpress-rsd.json) fits the route inventory on
July 17 and compares both policies on July 18 and 19. It found one eligible
XML-RPC route. Its literal discovery requests were all labeled malicious
(101 development, two test). Both policies made identical blocking decisions
on both days. The public data shows no precision gain. Reproduce with
`python -m benchmark.wordpress_precision DATA_DIR --rsd-replay`.

### Numbered editor lists

With both WordPress block and list policies enabled, the SQL comment rule
recognizes the exact numbered-list marker, matching ordered-list tags and
1–16 plain list items. Other detectors inspect the original content.
The prior engine blocked the one-, three- and sixteen-item fixtures.
[WordPress 7.2 and WooCommerce 11.4.1 shadow results](wordpress-ordered-lists.json)
show all three edits now receive MONITOR, reach the store and read back
unchanged. All 103 benign actions reached WordPress with zero would-blocks.
The separate malformed control still received a shadow BLOCK.

### Can earlier benign labels justify an exception?

Using only July 18 labels to propose matches, 41 blocked July 19 rows had
an identical request previously labeled exclusively benign. Promoting them
all to MONITOR would remove 40 false blocks and lose one malicious block.
One of the 40 benign observations also had a malicious counterpart on July 19,
which explains the difference from the 39 conflict-free observations above.
The replay publishes only counts and the runtime continues inspecting these requests.

Requiring at least two exclusively benign development observations instead
of one would remove 17 benign blocks and zero malicious blocks on July 19.
Minimum counts of five, ten and twenty recover four, three and one benign
blocks respectively. This retrospective sensitivity check counts occurrences
and exports no request values. Reproduce with
`python -m benchmark.wordpress_precision DATA_DIR`.

The [later-day replay](wordpress-support-drift.json) freezes the two-observation
candidate on July 18. On July 19, 47 requests matched the candidate. Downgrading
its blocks would reduce false blocks from 1,084 to 1,067 and preserve the
18,423 malicious blocks. On July 20–29, zero of 357,808 requests matched
the candidate. Those days therefore provide no independent confirmation of
the precision gain. The candidate is for offline evaluation only. Reproduce
with `python -m benchmark.wordpress_support DATA_DIR`.

### Rule matches across different WordPress requests

Run `python -m benchmark.wordpress_rule_shapes DATA_DIR` for the
[chronological replay](wordpress-rule-shapes.json). A group uses the sole blocking
rule, its match context or location, method, path depth (capped at five),
and presence of query and body. July 18 supplied 18 groups with at least five
distinct benign blocked requests and zero malicious blocks. Simulating a move
to review for those groups on July 19 removed three false blocks and lost
seven malicious blocks, all seven on previously unseen requests. The
July 20–29 baseline blocked no rows. This experiment stays offline.

With `--families`, the same experiment also requires equality of the set of
regex matches across the detector's inspection views. It excludes profile
deviations, matches longer than 128 characters, and sets larger than eight.
Match values stay in memory. The [family replay](wordpress-match-families.json)
found 19 candidate families. On July 19 it would recover ten benign requests
and lose one malicious detection. All eleven requests were absent from
development. Nine recoveries and the lost detection came from NW-SQL-004.
The remaining recovery came from NW-CMD-001. These July 19 outcomes are
exploratory evidence for review, not a held-out test of a newly selected rule.

### ML scores on existing WordPress blocks

Run `python -m benchmark.wordpress_block_scores DATA_DIR BUNDLE` to score
the frozen July 19 rules-only block queue with the reference portable ensemble.
The [score report](wordpress-block-scores.json) identifies the bundle by digest.
All 1,084 benign and 18,423 malicious blocks scored at least 0.85. Zero benign
blocks scored strictly below the lowest-scoring malicious block. A low-score
cutoff on this model alone cannot recover a false block on this replay while
retaining every existing malicious block. This finding is specific to this
queue and the reported precision of the model output.

### Validating NW-SQL-004 in WordPress

Run `python scripts/check_wordpress.py --shop --sql-validation`. The
[isolated rehearsal](wordpress-sql-fixture.json) checks private draft title
readback and empty public WordPress and catalog searches for ordinary book
titles with parenthesized editions. All nine forwarded actions matched
NW-SQL-004 and would block in enforcement. The separate benign counter covers
the other fixture actions. Only numeric features of these nine synthetic
actions enter the experiment. These body and query observations do not
reproduce the public path cases.

Train the advisory logistic regression with
`python -m benchmark.train_wordpress_challenger DATA_DIR docs/wordpress-sql-fixture.json`.
The training input combines July 18 SQL-rule blocks and six verified draft
and WordPress search examples. It deduplicates feature vectors and excludes
contradictory vectors from the fit. All positive development vectors constrain
the low-score review cutoff. Export verifies score parity with scikit-learn.
The [numeric bundle](../benchmark/wordpress-sql-challenger.json) records
weights, scaling, cutoff and training counts. Catalog labels and July 19
labels do not participate in fitting.

### Shadow testing the frozen SQL challenger

Run `python scripts/check_wordpress.py --shop --sql-challenger` on a fresh
store. The probe scores numeric features of each actual title save and search,
checks the upstream outcome and reconciles its shadow decision with the journal.
The catalog route is reserved from fixture training and the three titles differ
from the training titles. None of the nine verified false blocks crossed the
frozen low-score review cutoff of 0.001624. The malformed control was still
flagged. [Live results](wordpress-sql-live-shadow.json)

Reproduce the [public replay](wordpress-sql-model-replay.json) with
`python -m benchmark.shadow_wordpress_challenger DATA_DIR benchmark/wordpress-sql-challenger.json docs/wordpress-sql-fixture.json`.
Only blocks for which NW-SQL-004 was the sole blocking rule are eligible.
On July 19 the challenger proposed one benign review out of nine eligible
benign blocks and zero out of 893 eligible malicious blocks. The proposed
review's feature vector was absent from development. That would move the
overall result from 1,084 to 1,083 false blocks while retaining 18,423 malicious
blocks. July 19 is a repeatedly studied regression set. The fresh store uses
the same fixture stack and provides benign workflow evidence only. The model
remains advisory and outside the serving image.
