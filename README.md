<img src="screenshots/nightwatch.svg" width="100%" alt="NIGHTWATCH · Web application firewall with 30 rules, 10 threat classes and three optional models">

<p align="center">
  <a href="#run-locally"><strong>Quick start</strong></a> &nbsp; · &nbsp;
  <a href="#try-quick-test">Quick Test</a> ·
  <a href="#follow-a-request"><strong>How it works</strong></a> &nbsp; · &nbsp;
  <a href="#inspect-the-models"><strong>Model results</strong></a> &nbsp; · &nbsp;
  <a href="#detection-validation"><strong>Detection</strong></a> &nbsp; · &nbsp;
  <a href="#multi-worker-staging"><strong>Staging</strong></a> &nbsp; · &nbsp;
  <a href="#investigate-false-positives"><strong>Investigate</strong></a> &nbsp; · &nbsp;
  <a href="#operator-api"><strong>API</strong></a> &nbsp; · &nbsp;
  <a href="#verify-a-change"><strong>Tests</strong></a>
</p>

# NIGHTWATCH

A Python reverse proxy for studying web traffic. See which rule matched a request, compare the verdict with three model predictions, and inspect the evidence in a live Flask dashboard.

> **Staging status** · The lab includes optional ML. The two-replica staging stack uses rules only. [Independent evaluation](docs/evaluation.md) found low anomaly coverage, so keep this build off public production traffic.

![NIGHTWATCH traffic dashboard with one allowed request selected by the ML review filter](screenshots/10-ml-review.png)

**Why did a normal search get flagged?** In this example, all three models marked a request for books as suspicious. Their combined score was **0.89**. No rule matched, so NIGHTWATCH forwarded the request and tagged it for **ML review**. Use the filter under **Traffic** to find these disagreements in the 50 most recent log entries.

<details>
<summary><b>Explore the dashboard gallery</b></summary>

| Threats | Rule catalog |
| --- | --- |
| ![Threats and source addresses](screenshots/04-threats.png) | ![Rule catalog](screenshots/05-rules.png) |
| **Blocklist** | **Light theme** |
| ![Active blocks](screenshots/07-blocklist.png) | ![Daywatch overview](screenshots/02-overview-daywatch.png) |

</details>

[Product status, development history and proposed release criteria](docs/product-status.md)

## Run locally

### HTTPS pilot

With Docker Compose, Python 3.12 and OpenSSL 3 installed on macOS or Linux, run this from a checkout containing the pilot launcher.

```bash
python3 scripts/pilot.py run
```

This starts the isolated stack and watches for local certificate renewal. Open the [operator dashboard](https://127.0.0.1:18081/ui) using the [TLS and authenticator setup](docs/operations.md#quick-start). Stop the watcher with Ctrl+C, then use `python3 scripts/pilot.py down` to stop the services. Data volumes are preserved.

### Single-worker Python lab

Use Python 3.12 and a local test environment. Keep the demo on loopback. SQL records retain IP addresses, paths and user agents. Query strings are omitted from new database entries. Use synthetic traffic.

```bash
git clone https://github.com/CRAzyAbd/nightwatch.git
cd nightwatch
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python scripts/setup_env.py
python app.py
```

Open [the dashboard](http://127.0.0.1:5000/ui). Find your generated username and password in the root `.env`. The setup script leaves existing files untouched. A fresh checkout starts in **rules-only mode**. The dashboard and analysis API work without a backend.

To try forwarding, start the demo in a second terminal from the repository root.

```bash
.venv/bin/python target_app.py
```

In a third terminal, send a normal request through the proxy. Look for the `X-Nightwatch-Verdict` response header, then find the request under **Traffic**.

```bash
curl -i 'http://127.0.0.1:5000/search?q=books'
```

<details>
<summary><b>Docker Compose alternative</b></summary>

From the repository root, generate `.env` once if needed. The Compose stack includes Nginx, a single Gunicorn worker, and a separate demo backend.

```bash
python3 scripts/setup_env.py
docker compose up --build -d
docker compose ps
```

Visit [the Compose dashboard](http://127.0.0.1:8080/ui). The proxy starts in rules mode on a fresh volume. To add the three-model ensemble to this local lab, run the offline trainer. Retrain existing model volumes once during migration. The proxy reads only the new numeric export.

```bash
docker compose stop waf
docker compose run --rm --build trainer
REQUIRE_ML=1 docker compose up -d --force-recreate waf
```

Run `docker compose down` to stop the lab. Named volumes retain the database and trained models.

</details>

<details>
<summary><b>Upgrading an older checkout</b></summary>

- Set independent random `API_SECRET_KEY` and `JWT_SECRET_KEY` values of at least 32 characters each, plus a unique `ADMIN_PASSWORD` of 12–72 bytes. The [configuration template](docker/.env.example) lists optional settings. Sign in again after rotating keys.
- Management clients need a Bearer token, including for `POST /api/analyze`. Health checks stay public. The dashboard uses the same origin and keeps its token in tab storage.
- Compose now binds to `127.0.0.1:8080` and stores SQLite at `/app/data/nightwatch.db`. Back up old data before upgrading. No automatic database migration runs.
- Keep `TRUST_PROXY` unset for direct connections. The supplied Compose configuration enables it behind a single Nginx hop. Leave AbuseIPDB disabled unless you intend to send IPs to that service.

</details>

## Try Quick Test

Sign in as administrator in the [local Python lab](#single-worker-python-lab).
Open **Quick Test** beside the page heading and choose **Analyze request**.
The playground runs the loaded detection engine and policy. The samples stay out of
traffic records, incident totals and model drift statistics. Use synthetic data.

| Example | Fresh rules-only lab | What to inspect |
| --- | --- | --- |
| Book search | Allow | Check the path and change the search term. |
| Scanner identification | Monitor | See how a header affects the risk score. |
| Script markup in a draft | Block | Read the matched rule, severity and developer guidance. |

**Would block** is the shadow-mode preview of a block. Close the dialog with Escape.
For a two-screen walkthrough, open the dashboard in one window and the local demo
site through the proxy in another. [Guided demonstration](docs/operations.md#guided-local-demonstration)

## Follow a request

| Stage | What NIGHTWATCH does |
| --- | --- |
| 01 · Source | Checks the rate window, active IP blocks and optional AbuseIPDB reputation. A blocked IP stops here. |
| 02 · Rules | Inspects the URL, body and header values using [30 rules across ten categories](core/regex_rules.py). |
| 03 · Models | Extracts [30 features](core/feature_extractor.py). If models are loaded, the vote combines Random Forest (30%), XGBoost (35%) and LightGBM (35%). |
| 04 · Decision | [The engine](core/engine.py) assigns a verdict. The [proxy](api/proxy.py) forwards or rejects the request and records the decision. |

**ALLOW** below 0.30 · **MONITOR** from 0.30 to below 0.65 · **BLOCK** at 0.65 or above. Monitored traffic still reaches the backend. A block returns HTTP 403.

With a rule match and a valid prediction, the starting score is 55% rule severity and 45% model probability. High and critical matches always retain at least their rule score. Strong agreement raises the minimum score to 0.90. Missing models or failed predictions leave rule scores intact. Without a match, the engine retains its heuristic score and marks model probabilities of 0.85 or higher for review.

## Inspect the models

Stop the local WAF before training. macOS users may need the OpenMP runtime (`brew install libomp`). From the activated environment, run the following.

```bash
python ml/dataset_builder.py
python ml/trainer.py
python app.py
```

Check [health](http://127.0.0.1:5000/api/health) for `"ml_available": true`. Set `ML_ENABLED=false` before startup to compare rules-only behavior. Load only trusted model files.

![Model dashboard showing the saved evaluation, voting weights and drift monitor](screenshots/11-training-report.png)

**What the scores mean.** The bundled generator produces 406 synthetic examples, split evenly between benign and attack labels. The [saved report](ml/saved_models/training_report.json) shows F1 of 1.00 for each model on 82 held-out examples after training on 324. The scaler is fitted separately for each training fold. These results describe one small synthetic dataset. The book search above illustrates why real traffic needs separate evaluation.

**[Full ML container](docs/ml-release.md)** · All three models run from one read-only numeric export. The Linux ARM64 proxy measured 195 MB, down from 1,643 MB. Its scan reported zero package findings. The separate offline trainer has one unresolved high-severity finding.

**[Public model evaluation](docs/public-apps.md#numeric-ensemble-compared-with-rules)** · Blocking decisions were unchanged across 11,549 public inputs. The model flagged 3,120 benign inputs for review. Keep the ensemble offline and validate each application in shadow mode.

**[Retraining and calibration](docs/public-apps.md#offline-advisory-calibration)** · The calibrated candidate cut benign reviews from 3,120 to 668 on the same sample. It lost 706 WordPress positive reviews. Both candidates remain offline. The [per-application check](docs/public-apps.md#check-individual-advisory-changes) tracks every added and lost review.

**[WordPress recovery](docs/public-apps.md#wordpress-advisory-recovery)** · The offline candidate recovered all 706 lost positive reviews but added 1,798 benign reviews. On [later benign traffic](docs/public-apps.md#later-wordpress-review-volume), eight distinct inputs accounted for 307,797 priority signals. Only VAmPI cleared the separate [per-application priority screen](docs/public-apps.md#application-specific-priority-thresholds). No model was promoted.

**[Portable scoring](docs/public-apps.md#portable-inference-latency)** · Sharing identical tree paths reduced p99 scoring time from 179–181 µs to 156–159 µs across three six-worker runs. All three probabilities matched exactly on the public sample. These timings cover inference alone.

**[Rules-only container](docs/hardening.md#container-comparison)** · The patched Alpine image measured 195 MB, down from 393 MB. The local scan matched all 38 OS packages and 29 Python distributions against the inventory and reported zero findings. Rescan every release.

[Build a local release candidate](docs/releases.md) · Choose a rules-only or full image. [Sign the inventory](docs/releases.md#sign-and-verify-the-inventory), [scan installed packages](docs/releases.md#inspect-dependency-findings) and rehearse a rollback on both staging replicas.

## Multiple applications

[Manage separate pilots](docs/applications.md) · Run two loopback applications with independent databases, policies, credentials and incident reports. Use `check-all` to validate every project and `up-all` to start each one after its predecessor passes HTTPS readiness. The isolation drill verifies that policy changes and escalations stay with the intended application.

## Multi-worker staging

[Private multi-host template](docs/private-pilot.md) · Two workers on distinct hosts, private ingress rules and a certificate request. The [read-only rollout check](docs/private-pilot.md#check-the-running-pilot) compares pod placement, endpoints and certificate status. Tested offline. Live cluster testing remains open.

[Notification drill](docs/operations.md#test-notification-delivery) · Verify alert retry and resolution internally. External delivery is opt-in.

[Encrypted snapshots](docs/operations.md#scheduled-encrypted-snapshots) · A daily timer template and an archive-only restore check for the pilot.

[Rehearse PostgreSQL recovery](docs/operations.md#rehearse-a-database-restore) · Verify records and sequence state from a disposable deployment on an independent database instance.

[Launch the eight-service stack](docs/operations.md) to exercise shared quotas, fail-closed dependency handling and dashboard monitoring. Nginx balances two firewall replicas with two Gunicorn workers each. Both share PostgreSQL and Redis. The [failover drill](docs/operations.md#single-host-failover-drill) stops one replica at a time. Traffic, operator and Grafana listeners use HTTPS on separate loopback ports with a 30-day local certificate.

![Grafana during local traffic and rate limit checks](screenshots/12-grafana.png)

**[Sustained HTTPS test](docs/hardening.md#mixed-https-traffic)** · Two replicas handled 9,000 requests over three minutes at 50 requests per second. All responses matched the expected result and every request was recorded in PostgreSQL. The median was **7.11 ms** and p99 was **10.22 ms** on the local ARM64 fixture. The [dependency drill](docs/operations.md#verify-dependency-outages) also verifies that neither replica forwards traffic during a database or Redis outage.

## Detection validation

[Contextual rule inspection](docs/public-apps.md#contextual-rule-inspection-and-wordpress-lists) · [API access sequences](docs/operations.md#access-after-denials) · [Rolling baselines](docs/operations.md#rolling-application-baselines) · [Cross-route incidents](docs/operations.md#cross-route-incident-investigation)

On the July 19 public WordPress replay, NIGHTWATCH blocked 1,084 of 21,309 benign requests. Trusting prior benign labels would remove 40 false blocks and lose one malicious detection. In a separate isolated store, all three numbered-list drafts saved and read back intact, with zero would-blocks across 103 benign actions. [Public replay](docs/public-apps.md#can-earlier-benign-labels-justify-an-exception) · [Editor validation](docs/public-apps.md#numbered-editor-lists)

**[Replica recovery](docs/releases.md#per-replica-decision-checks)** · Staging verifies the demo response and database decision on both replicas through replacement and rollback. New release checks require a v2 rollback receipt. The [two-stage load test](docs/operations.md#two-stage-replica-load-test) completed **45,000 HTTPS requests** at 100 and then 150 per second on an isolated runner, with no errors or missed slots. A [higher-load rehearsal](docs/operations.md#three-stage-replica-load-test) reconciled all 174,194 completed calls, but missed 2,806 of 177,000 scheduled slots at 200–250 requests per second.

[Editor and path intelligence](docs/public-apps.md#dotted-template-paths-and-editor-blocks) · [JSON field contracts](docs/public-apps.md#owner-defined-json-string-lengths) · [Behavioral priority](docs/operations.md#behavioral-priority) · [ML feature comparison](docs/public-apps.md#structural-ml-features)

**[Deployment reports and incident history](docs/operations.md#deployment-reports-and-incident-history)** · Inspect a 23-check report in Overview. Grafana tracks replica availability, changes in review volume, upstream denials and firing alerts. The [six-minute HTTPS benchmark](docs/operations.md#load-generator-scheduling-and-memory) completed **27,000 of 27,000** requests on an isolated GitHub runner. The local generator missed nine starts at the same target.

**[Deployment health](docs/operations.md#deployment-health-score)** · Run
`python -m benchmark.health` to see which checks passed, failed or lack
evidence. The [six-minute HTTPS test](docs/operations.md#extended-replica-endurance)
recorded all 26,996 requests sent on the rerun. Four late starts kept the
75 requests/s target on hold.

[WordPress formatting](docs/operations.md#wordpress-inline-formatting) · [Repeated denials](docs/operations.md#repeated-application-denials) · [Application calibration](docs/operations.md#per-application-calibration) · [Live behavior](docs/operations.md#live-behavior)

[WordPress match context](docs/public-apps.md#template-and-sensitive-path-context) · [Backend authorization signals](docs/operations.md#upstream-authorization-context) · [Hourly shadow baselines](docs/operations.md#hourly-shadow-baselines) · [Decision details](docs/operations.md#reading-decision-details)

**[Two-replica endurance](docs/operations.md#five-minute-replica-endurance-check)** · The local HTTPS test recorded all 15,000 requests in five minutes with 7,500 per replica, zero errors and 8.16 ms p95 end-to-end latency. [Deployment qualification](docs/product-status.md#deployment-qualification-from-paired-observations) requires independently labeled outcomes and paired timing evidence from the intended application.

**Release assessment · Private shadow pilot.** Both public evaluations still put automatic blocking on hold.

| Application | Would block | What changed |
| --- | --- | --- |
| [WordPress](docs/public-apps.md#wordpress-read-only-resources) | 18,423 / 33,697 positives and 1,084 / 21,309 benign | Read-only assets caught 104 more positives on July 19 with no additional false blocks. |
| [crAPI](docs/public-apps.md#crapi-shadow-coverage-across-workers) | 186 / 389 positives and 0 / 180 benign | One worker flagged another 197 bursts and three unusual lengths for review. These were forwarded. |

[Shared burst counters](docs/operations.md#shared-burst-detection) flagged 197 of 200 repeated synthetic requests across eight Redis clients. [Mixed WordPress drafts](docs/wordpress-headings.json) saved unchanged in a separate isolated store rehearsal with zero would-blocks across 79 benign actions.

[WordPress rule analysis](docs/public-apps.md#wordpress-rule-locations) · [Conditional API checks](docs/operations.md#conditional-api-fields-and-source-bursts) · [Sustained Redis test](docs/operations.md#sustained-shared-counter-test)

[Feedback safeguards](docs/operations.md#recommendations-from-shadow-decisions) · [Recovery and failback](docs/operations.md#recovery-across-clean-ci-runners) · [Signed release check](docs/product-status.md#candidate-release-check)

[Release criteria and measurements](docs/product-status.md#release-assessment) ·
[Elasticsearch rehearsal](docs/operations.md#rehearse-elasticsearch-collection)

| Latest check | Result | Interpretation |
| --- | --- | --- |
| [November and synthetic cases](docs/public-apps.md#later-wordpress-window-and-api-checks) | 0 of 4,665 normal WordPress records blocked. All 264 synthetic checks passed. | Every normal November input had appeared in July. The earlier false blocks still matter. |
| [Five model families](docs/public-apps.md#comparing-five-model-families) | The top development candidate scored 0.88235 test F1. | 63 benign WordPress reviews exceed the budget. The model stays offline. |
| [Prediction experiments](docs/public-apps.md#selective-scoring-and-prediction-cache-trial) | 3,257 inputs preserved verdicts and review flags. | Skipping strong matches changed 245 risk scores. |

[Collect security events](docs/operations.md#collect-security-events) · [Read detection and model cost panels](docs/operations.md#read-the-detection-panels)

[Two new labelled datasets](docs/public-apps.md) show why each application needs a separate policy. The candidate adds identifier slots and JSON field checks to existing rules. These are offline simulations. All new features are opt-in.

| Application | Default recall | Structured recall | Structured false blocks | Decision |
| --- | ---: | ---: | ---: | --- |
| VAmPI lab | 39.55% | 74.33% | 0 / 2,002 | Review |
| crAPI lab | 0.00% | 47.81% | 0 / 180 | Hold |
| WordPress honeypot | 54.07% | 96.29% | 15,078 / 21,309 | Hold |

**[crAPI route coverage](docs/public-apps.md#explicitly-closed-api-inventories)** · A partial policy can now require listed routes under selected API prefixes. Closing three GET inventories raised detection from 99 to 186 of 389 positive records, matching the structured result above. Both policies blocked zero of 180 benign records. Counting distinct nonconflicting inputs gives 185 of 188 positives and zero of 69 benign inputs. This small sample leaves the policy on hold.

**[crAPI repeat analysis](docs/public-apps.md#crapi-repeat-coverage)** · One input with conflicting labels accounted for 200 of 203 missed positive records. A 60-second repeat window surfaced 140 of those records. The combined replay also flagged four benign records. [Optional shadow telemetry](docs/operations.md#shadow-mode) counts repeats without changing decisions.

**[Application-owned JSON values](docs/public-apps.md#application-owned-json-values)** · Supply reviewed string options and integer ranges for documented API fields. Try them in shadow mode before enabling enforcement.

**Pilot an application** · [Connect a backend](docs/operations.md#onboard-a-backend) · [Preview and roll back policies](docs/operations.md#application-policies) · [Inspect would-block decisions](docs/operations.md#shadow-mode)

**WordPress shadow check** · [Run it locally](docs/operations.md#wordpress-shadow-rehearsal) with `python3 scripts/check_wordpress.py`. WordPress 7.2 returned the expected content for all 59 scripted visitor actions. None would have been blocked. A separate form control verified shadow forwarding.

**[Editor and store check](docs/operations.md#wordpress-editor-and-store)** · Add `--shop` to exercise WooCommerce and a signed-in draft edit. A narrow, optional WordPress setting prevents the SQL comment rule from mistaking standard paragraph markers for a threat. All four [multi-paragraph drafts](docs/wordpress-editor.json) saved exactly, with zero would-blocks across 77 benign actions. The malformed control still triggered. This scripted check covers edits up to 32 paragraphs.

**[Compare shadow policies](docs/operations.md#compare-shadow-policies-on-wordpress)** · On the same 71 scripted WordPress actions, an isolated candidate reduced would-blocks from 12 to zero while flagging all five policy controls, including missing or mismatched collection selectors. No default policy changed.

**[Store concurrency](docs/operations.md#sqlite-write-contention)** · With 24 clients, p99 fell from **793–896 ms to 214–240 ms** and throughput rose from 171 to 190–193 requests per second. Median latency rose from 79–82 ms to 115–116 ms. All 2,982 decisions and 84 isolated carts reconciled in each completed run. [Stage timings](docs/wordpress-performance.json) cover a local SQLite fixture with WooCommerce.

**Upstream HTTPS latency** · An opt-in connection pool reuses TLS connections for eligible anonymous reads. Across two isolated WooCommerce installations, four-client p95 catalog forwarding time fell from 26.91 to 23.21 ms and from 27.46 to 24.12 ms. Apache verified all 1,600 reads. The feature defaults to off. [Configuration and measurements](docs/operations.md#reuse-upstream-https-connections)

**Cart and checkout latency** · Four isolated WooCommerce installations verified 768 orders. TLS reuse reduced median empty-cart forwarding time by 3.3–6.3 ms. Checkout p95 varied in both directions. [Timings and order verification](docs/operations.md#https-cart-and-checkout-latency)

**Order creation profile** · In the isolated store, creating a draft from a cart took 13.7–14.8 ms at the median and issued 78 database queries. Database calls accounted for 75–78% of draft elapsed time. The full checkout PHP request took 78.6–80.1 ms at the median. [PHP and MariaDB measurements](docs/operations.md#profile-woocommerce-order-creation)

**Draft metadata trace** · Each synthetic draft wrote eight order fields and nine item fields. Pre-insert lookups and cache refills accounted for about 1 ms per order. A two-line taxable, discounted and shipped draft used 147 → 131 median queries with the experimental writer. [Field map and existing-draft results](docs/woocommerce-metadata.md#two-line-draft-comparison)

**[Paired store timings](docs/wordpress-long.json)** · Six paced clients completed 5,751 requests and verified 162 carts in 16 minutes 19 seconds. The shared host saw a p99 of 1,213 ms. The slowest response spent 2,072 of 2,299 ms upstream. [Run the same check](docs/operations.md#sustained-concurrent-store-test) with `--shop --long-run`. Repeat on a dedicated host before setting latency targets.

**[Extended store rehearsal](docs/operations.md#sustained-concurrent-store-test)** · `python3 scripts/check_wordpress.py --shop --endurance` verified 3,834 requests and 108 carts in 10 minutes 34 seconds. Six paced clients saw a p99 of 75.78 ms and a maximum of 1,054.59 ms.

**[Sustained concurrent store test](docs/operations.md#sustained-concurrent-store-test)** · `python3 scripts/check_wordpress.py --shop --sustained` exercises 54 isolated carts and checks 1,917 decisions across nine windows.

**[Five-minute rehearsal](docs/operations.md#five-minute-wordpress-shadow-test)** · `python3 scripts/check_wordpress.py --shop --soak` checks 900 additional requests against the running store and verifies each logged decision.

**[Public policy evaluation](docs/evaluation.md#waf-data-v2)** · The screened draft found 913 additional anomaly labels but also flagged four more normal requests. No gain on the separate held-out split. The candidate remains offline.

**[Rule analysis](docs/public-apps.md#which-rules-blocked-legitimate-traffic)** · A reviewed flag policy moved 186 labelled benign blocks to monitoring over two public replay days without losing detections. These previously examined records still exceed the 1% false-block budget.

[Paired precision check](docs/public-apps.md#required-form-fields) · On the July 19 public replay, opt-in required form fields detected 17 more labelled positives without losing any existing detections or adding false blocks. Precision moved from 94.3743% to 94.3792%. The 1,091 existing false blocks remain.

[WordPress replay](docs/public-apps.md#wordpress-replay-with-incomplete-route-coverage) · Monitoring unknown routes reduced false blocks to 1,091 of 21,309, with 54.31% block recall. This still exceeds the 1% budget. Use [shadow mode](docs/operations.md#shadow-mode) on an isolated pilot to inspect would-block decisions before enforcement.

On VAmPI, exact paths blocked 824 legitimate requests that the structured profile forwarded. For WordPress, the structured profile still blocked 70.76% of requests labelled normal. Keep it off live traffic. [Draft and evaluate an application policy](docs/evaluation.md#private-holdout) using separate fit and holdout data.

**[Real traffic check](docs/evaluation.md#production-trace-and-pilot-decision)** · On an anonymized production archive, default rules agreed with 20 of 47,561 recorded ModSecurity interventions. Masked paths and incomplete request data limit interpretation. Hold live enforcement until independently reviewed traffic from the intended application passes its release criteria.

| Offline test · CSIC | Normal requests blocked | Labeled anomalies blocked | Engine p95 |
| --- | ---: | ---: | ---: |
| Rules only | 0 / 5,000 | 762 / 5,000 (15.24%) | 0.251 ms |
| Rules + bundled ensemble | 0 / 5,000 | 762 / 5,000 (15.24%) | 3.273 ms |
| Rules + application profile in block mode | 0 / 5,000 | 3,721 / 5,000 (74.42%) | 0.265 ms |

The [original CSIC profile](docs/evaluation.md#application-profile) models exact routes and query or form fields from trusted normal training traffic. Its first deployment should be in monitor mode. The application owner must review new routes and field changes before enforcement.

CSIC uses generated traffic and includes harmless anomalies. In the earlier 1,000-normal evaluation, the research model tagged 718 for review. [Read the evaluation record](docs/evaluation.md) for precision, recall, the historical NASA trace and the promotion decision.

## Investigate false positives

**[Group repeats](docs/operations.md#group-repeated-alerts)** · Investigate folds matching, untouched cases on the current page into five-minute groups. Open a group to act on one case or turn grouping off to see the full list. Counts, decisions and histories stay intact.

**[Inspect ML advisories](docs/public-apps.md#advisory-grouping-replay)** · Traffic → ML review shows every match by default. Turn on **Group repeats** to fold matching advisories. In public WordPress replays, grouping reduced initial rows by 90.1% on repetitive benign traffic and 18.5% on [mixed traffic](docs/public-apps.md#mixed-label-advisory-replay). On that mixed sample, 269 positive advisories appeared behind a benign first row. Expand a group before judging its members. These percentages measure display volume only.

**[Work a case](docs/operations.md#case-ownership-and-resolution)** · Choose **Unassigned** and claim a case. Use **Assigned to me** to see your queue. Open **Timeline** to check prior labels and ownership changes before resolving or reopening a case. If you need an administrator, choose **Escalate**. An administrator can **Accept** the handoff. [Monitoring](docs/operations.md#responding-to-alerts) groups outstanding handoffs across replicas into one alert per isolated stack. Resolution leaves the detection policy unchanged.

Open **Investigate** as a reviewer or administrator to explore seven or 30 days of history. Select a day and choose a rule or enter a policy revision to [search across pages](docs/operations.md#investigate-engine-decisions). Narrow the current page by route or review status. Compare blocked and would-block requests before recording a verdict. [Policy recommendations](docs/operations.md#recommendations-from-shadow-decisions) use reviewed shadow cases for the active revision. Administrators control publication and rollback and can download a [24-hour incident report](docs/operations.md#responding-to-alerts) with counts by revision, decision and label.

<details>
<summary><b>See a rule investigation and timeline in shadow mode</b></summary>

![Three related pending alerts in one expandable row](screenshots/15-grouped.png)

![Three synthetic shadow decisions for a single rule and policy revision](screenshots/13-investigate.png)

![Reviewer timeline with a corrected label, ownership and resolution](screenshots/14-timeline.png)

</details>

## Operator API

[Named operators](docs/operations.md#named-operators) can use individual passwords and authenticator codes with admin, reviewer or viewer access. [Optional single sign-on](docs/operations.md#optional-single-sign-on) maps a provider identity to a named role. The default staging accounts are for the local demo.

`GET /api/health` checks process health and `GET /readyz` checks dependencies. Sign in with `POST /auth/login` using JSON fields `username` and `password`. Staging also requires `otp`, a six-digit string from the [enrolled authenticator](docs/operations.md#operator-access). Send `Authorization: Bearer <token>` on all other management API requests. The [viewer role](docs/operations.md#operator-access) can inspect dashboards and logs. Admin access is required for analysis, reputation queries and policy changes. Refresh rotates the token and logout revokes it server-side.

| Task | Endpoints |
| --- | --- |
| Admin preview with the active policy and no traffic entry | `POST /api/playground` |
| Score and log without forwarding | `POST /api/analyze` |
| Inspect recent activity | `GET /api/dashboard/data` · `GET /api/logs` · `GET /api/logs/attackers` |
| Review stats and rules | `GET /api/stats` · `GET /api/stats/daily` · `GET /api/rules` |
| Inspect ML | `GET /api/model-report` · `GET /api/drift` |
| Review operator events (admin) | `GET /api/audit?limit=50` · [event fields and pagination](docs/operations.md#operator-audit-log) |
| Manage source IPs | `GET /api/blocklist` · `POST /api/blocklist/add` · `POST /api/blocklist/remove` |
| Check reputation and limits | `GET /api/threat/check/<ip>` · `GET /api/threat/ratelimit` |

## Verify a change

```bash
ML_ENABLED=false EXPECT_ML=0 python scripts/check.py
# After training
EXPECT_ML=1 python scripts/check.py
```

The [test runner](scripts/check.py) uses temporary databases and credentials, with external reputation checks disabled. [GitHub Actions](.github/workflows/checks.yml) runs both modes on pushes and pull requests. A separate job checks replica failover and [restores a PostgreSQL backup](docs/operations.md#rehearse-a-database-restore) into a temporary database for comparison.

**Lab limits** · The single-worker lab uses SQLite and process-local rate windows. The [staging profile](compose.staging.yml) shares windows through Redis. Both profiles use SQL for active blocks and UTC-day totals. The dashboard loads charts from cdnjs and fonts from Google Fonts.

---

Built by [Abdullah Ahsan](https://github.com/CRAzyAbd) · [Portfolio](https://crazyabd.github.io/)
