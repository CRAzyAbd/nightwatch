# NIGHTWATCH product status

**Current assessment · Private shadow pilot.** NIGHTWATCH is a self-hosted web application firewall with enough operating tooling for a controlled shadow pilot. Its clearest first audience is a team responsible for a web application or API that knows its routes and can review samples of its traffic.

A visitor's request reaches the proxy first. The proxy checks traffic limits, detection rules and the application's active policy. In shadow mode the operator can see a would-block decision while the visitor continues to the application. A reviewer can label the event, an administrator can preview and publish a revised policy, and the team can roll that revision back. This gives the team a way to find rules that disrupt real users before enabling enforcement. [Request walkthrough](../README.md#follow-a-request) · [Operator guide](operations.md)

## How the project got here

The original repository already had a working firewall and dashboard. The later upgrade series began with the dashboard, access and training repair in `138ebce`. The table groups the capabilities by what they deliver. The complete history preserves the individual changes and their authors. [Original foundation](https://github.com/CRAzyAbd/nightwatch/commits/f4da009) · [Upgrade history through the approved profiling release](https://github.com/CRAzyAbd/nightwatch/compare/f4da009...3dc1f8b)

| Area | Engineering work | What an operator gains |
|---|---|---|
| Original foundation | Regex rules, feature extraction, optional model scoring, Flask reverse proxy, SQLite storage, rate limits, temporary IP blocks, JWT login and dashboard | Inspect a request, see a rule match, control bursts and review recent traffic. |
| Detection quality | Independent public replays, application-specific splits, analysis by rule and missed case, checked JSON types, route templates, allowed values and numeric ranges. WordPress checks cover editing, pagination, cart signatures and normal paragraph markers. | See which attacks a candidate detects and which legitimate requests it disrupts. |
| Model evaluation | Repaired training and scaling, three-model evaluation, calibration, portable numeric model export, independent holdouts and advisory-only workflows | Review uncertain traffic and compare models with the rules. The staging pilot runs rules and reviewed policies. |
| Policy lifecycle | Trusted per-application policies, preview, versioning, shadow forwarding, feedback, suggestions, audited publication and rollback | Try a change with a named application, see its effect and restore an earlier policy. |
| Identity and access | Separate traffic and operator listeners, TLS, certificate rotation, named roles, MFA, shared revocation, optional OIDC and audit records | Give reviewers, viewers and administrators different powers and track privileged actions. |
| Incident operations | Search and label cases, follow timelines, group repeats, claim and resolve cases, escalate to an administrator, export aggregate reports and deliver grouped alerts | Keep the evidence for each request while handling repeated events and passing work between people. |
| Deployment and recovery | PostgreSQL and Redis shared state, two replicas behind Nginx, failover and dependency-outage drills, encrypted backups and restore into a fresh environment, per-application Compose projects, private cluster templates | Rehearse losing a worker, restore state and run independent application pilots. |
| Release hardening | Pinned build inputs, non-root and read-only runtime images, separate training and inference, dependency inventories, scanning, signed release checks and rollout guards | Identify what ships and exercise candidate release and rollback procedures. |
| Measurement and throughput | Prometheus and Grafana, stage timing, sampled request tracing, sustained and concurrent load tests, SQLite write contention improvements, cached queries and opt-in upstream TLS reuse | Locate latency spikes and compare performance while verifying decisions and application state. |
| Store compatibility and profiling | Real WordPress and WooCommerce software with synthetic editors, carts and orders, Apache timing, and PHP, WordPress and MariaDB measurements around draft creation | Check that the store behaves correctly and distinguish WAF forwarding cost from work done by the shop. |

## Evidence and its limits

* **Detection.** On one public WordPress replay, monitoring unknown routes produced 1,091 false blocks among 21,309 benign requests and 54.31% block recall. That false-block rate of about 5.1% exceeds the project's 1% budget. On crAPI, a reviewed inventory detected 186 of 389 positives with zero blocks among 180 benign records. Application policy selection matters, and the benign crAPI sample is small. [Application results](public-apps.md)
* **Operator workload.** Grouping reduced initially visible ML advisory rows by 90.1% on repetitive benign WordPress traffic and 18.5% on mixed traffic. In the mixed replay, 269 positives sat behind benign representatives. ML grouping is opt-in and the underlying alerts remain accessible. [Grouping evidence](public-apps.md#mixed-label-advisory-replay)
* **Performance.** In two private store installations, four-client p95 catalog forwarding improved from 26.91 to 23.21 ms and from 27.46 to 24.12 ms with eligible HTTPS connection reuse. Checkout p95 moved in both directions in separate order tests. The timings depend on the route, host and visitor mix. [Catalog measurements](woocommerce-https.json) · [Checkout measurements](woocommerce-checkout.json)
* **Reliability.** CI exercises staging, WordPress, inference, application isolation, alert delivery, snapshot and recovery alongside the main test suite. The checks demonstrate the tested scenarios. Availability commitments need a representative deployment, an on-call owner and measured recovery objectives. [Release checks](https://github.com/CRAzyAbd/nightwatch/actions/runs/52373925788)
* **Product readiness.** The evidence is strongest for observation, investigation, repeatable local deployment and recovery drills. Independent labels from the intended application, operator workload over time, deployment-specific false-block and latency budgets, privacy and retention settings, and multi-host operating evidence remain release work. [Evaluation record](evaluation.md) · [Private pilot](private-pilot.md)

## Release assessment

Run `ML_ENABLED=false python -m benchmark.readiness` to reproduce the [public assessment](readiness.json).
Both candidates are on **hold** for automatic blocking.

| Policy | Observed false blocks | 95% upper bound | Observed recall | 95% lower bound |
| --- | ---: | ---: | ---: | ---: |
| WordPress with [read-only assets](public-apps.md#wordpress-read-only-resources) | 1,084 / 21,309 | 5.39% | 18,423 / 33,697 | 54.14% |
| crAPI scoped inventory | 0 / 180 | 2.09% | 186 / 389 | 42.90% |

The project screens for a false-block upper bound of at most 1% and a recall lower bound
of at least 50%. Wilson intervals assume independent observations. Replays with repeated
inputs provide limited evidence. The [197 burst and three length signals](public-apps.md#crapi-shadow-coverage-across-workers)
in the single-worker crAPI test are review opportunities. They do not count toward block recall. Keep [Extra Trees ranking](public-apps.md#refining-extra-trees-review-priority)
and [prediction caching](public-apps.md#cache-qualification-under-concurrent-workers) experimental.
The [Elasticsearch rehearsal](operations.md#rehearse-elasticsearch-collection) covers local
collection. Production event delivery needs a separate drill.

### Recheck public detection evidence

With the pinned public files in a private folder, run
`ML_ENABLED=false WORDPRESS_BLOCKS=1 python -m benchmark.regression --assets ../nw-eval --crapi ../nw-eval`.
This verifies both WordPress days against the prior and candidate counts, including
paired losses and new false blocks. For crAPI it reproduces the full aggregate comparison,
including overlaps and worker counts. Investigate any drift before refreshing references.
The ordinary test suite also reconciles the checked-in totals without the datasets.

### Evaluate a private pilot

Use `ML_ENABLED=false python -m benchmark.readiness --evidence ../private-evidence.json`.
Provide one JSON object for a single application, release and policy revision. Keep the
file and supporting records private. Record the following fields.

* `confusion` contains integer `tp`, `fp`, `tn` and `fn` counts from the same independent
  later labelled sample. Count only engine blocks or shadow would-blocks as positive.
  `critical_false_blocks` must be zero, with login, checkout and other critical paths exercised.
* Supply an object with numeric `observed` and owner-approved `limit` for each of
  `p95_added_ms`, `daily_review_minutes`, `restore_seconds` and `data_loss_seconds`. Measure
  the 95th percentile of paired proxy overhead, operator time per day and both recovery
  measures on the intended deployment. Agree on budgets before measurement.
* Set each field to true only after verifying the corresponding evidence.
  `independent_later_labels`, `critical_journeys_verified`, `rollback_verified`,
  `multi_host_failover_verified`, `external_alerts_verified`, `retention_reviewed`,
  `release_scan_passed` and `operator_assigned` are operator attestations.

Missing evidence or exceeded limits return a hold and exit status 1 for a private assessment.
Passing results advance to operator review. The command reads local aggregates and has no
deployment permissions. Independently check the source records before making a release decision.

## Proposed path to a supported release

1. **Complete the store investigation.** The [two-line draft comparison](woocommerce-metadata.md#two-line-draft-comparison) verified stored fields, metadata IDs and six callback scenarios. Keep the candidate experimental while assessing slower tail timings, concurrent edits and representative store extensions.
2. **Run one representative shadow pilot.** Establish who reviews incidents, collect authorized and de-identified samples, independently label normal and malicious traffic, and compare the policy on a later time period. Record time spent reviewing alerts and identify false blocks on critical routes.
3. **Qualify selected rules for that application.** Agree on acceptable false blocks, missed detections, tail latency and review workload with the operator. Exercise canary enforcement, immediate policy rollback and the application's critical user journeys.
4. **Prove the operating model.** Test upgrades, certificate and account rotation, alert delivery, backup restoration and worker or host failure on the intended infrastructure. Document observed recovery times, supported configurations and incident ownership.
5. **Package the first supported release.** Publish an installation and upgrade path, supported versions, release and security-update procedures, data retention controls and the measured limits for the pilot application. Expansion to more application types should follow their own validation.

Record those pilot results and the operator’s acceptance alongside the release decision.

## Candidate release check

Run this offline check before requesting approval for a rules-only release.
It combines the [private assessment](#evaluate-a-private-pilot) with a signed inventory
and a signed staging rollback record. It has no deployment authority. Keep the
inputs outside the checkout and protect the signing key separately.

1. Build and sign the inventory as described in the release procedure. Rehearse the
   same candidate on the disposable staging fixture. Add
   `--receipt ../rollback.json` to the signed `scripts/rollout.py --rehearse` invocation.
   A failed HTTPS readiness check triggers rollback even when the probe exits.
   The rehearsal records success only after both original images and HTTPS readiness
   are verified. A failed rollback needs operator intervention.
2. Add `image` (full sha256 image ID), `revision` (full Git hash), `application`,
   `policy_revision` (integer) and `verified_at` (ISO timestamp with UTC offset)
   to the private evidence. Verify the underlying evidence and the rollback record.
   Sign both files with `python scripts/release_signature.py sign FILE PRIVATE_KEY`.
   The three adjacent .sig files must verify against the trusted public key.
3. Run the following command with your own scope and agreed evidence lifetime.
   The example uses a 24-hour window.

```sh
ML_ENABLED=false python -m benchmark.release_check \
  --inventory ../inventory.json --receipt ../rollback.json --evidence ../private-evidence.json \
  --trusted-key ../release.pub --application store --policy-revision 4 --max-age-hours 24
```

Any error or hold must stop promotion. A successful check returns operator_review.
Signatures establish who approved these files only to the extent the signing key
is controlled. The check cannot independently verify operator attestations, the
source of traffic labels or multi-host availability. The [v2 staging rollback receipt](releases.md#per-replica-decision-checks)
supplements the application-specific rollback drill. Public replays and synthetic
runs cannot qualify a customer deployment.

## Deployment qualification from paired observations

Before the [candidate release check](#candidate-release-check), freeze one
application policy and image. Agree on critical journeys, budgets and a maximum
age. Keep all inputs private. The signed evidence must now include the
qualification summary, so regenerate older aggregate-only files.

Create a plan with these exact fields.

* Use the release inventory's `image` and `revision`, plus `application` and
  integer `policy_revision`. Use UTC timestamps with offsets for `frozen_at`
  and `verified_at`. The first marks the end of tuning and the second ends
  the observation window.
* Set `critical_journeys` to a nonempty list of distinct lowercase slugs such
  as login and checkout. Supply all eight boolean attestations listed under
  [private assessment](#evaluate-a-private-pilot). Set unverified items to false.
* For `p95_added_ms` supply only the numeric limit. Include observed and limit
  for daily_review_minutes, restore_seconds and data_loss_seconds.

Join independently reviewed labels to exported shadow decisions offline.
For each event provide a JSONL object containing only application, policy_revision,
image, revision, event_id (32 lowercase hex digits), timestamp, label (benign or
malicious), shadow_verdict (BLOCK, MONITOR or ALLOW), journey (a lowercase slug),
direct_ms and proxy_ms. The last two must represent the same operation under
comparable conditions. Collect timings on safe, isolated fixtures. Never repeat
a real transaction for timing. Exclude raw paths, bodies and personal data.
Event IDs must be unique. Validate completeness against the source externally.

```sh
ML_ENABLED=false python -m benchmark.qualification ../plan.json ../pairs.jsonl > ../evidence.json
```

The command rejects mixed scopes, duplicate IDs and observations outside the
frozen window. It counts only shadow BLOCK as positive, requires benign coverage
of each critical journey and computes nearest-rank p95 of individual differences
(proxy minus direct), floored at zero. End-to-end latency alone cannot supply
this metric. A budget failure returns nonzero. Inspect the aggregate with
`python -m benchmark.readiness --evidence ../evidence.json`. Sign only reviewed
evidence. The release check reconciles sample counts, journey coverage and
freshness of the full window. A signature cannot prove independent labels,
representativeness, truthful pairing or a complete export. Neither synthetic
tests nor the public corpora qualify a customer deployment.
