# Labelled application validation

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
