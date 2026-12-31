# NIGHTWATCH operations guide

**Release decision · staging only.** This profile is an isolated, single-host exercise. It runs with rule enforcement, a local echo service and generated credentials. Keep it on loopback. Do not point real traffic at the demo backend.

## Quick start

Use macOS or Linux with Python 3.12, Docker Compose v2 with environment-backed secrets and OpenSSL 3. Start the Docker engine first. From the repository root use `python3 scripts/pilot.py run`. The launcher uses only the Python standard library on the host. It builds the images, starts the demo with the default quota, checks HTTPS readiness and keeps the certificate watcher in the foreground. No system trust store or scheduled service is changed.

1. Open the generated files privately. For `admin`, use `ADMIN_PASSWORD` from `.env.staging` and enroll `ADMIN_TOTP_SECRET` from `.env.mfa` in an authenticator. Keep secrets out of terminals, chats and screenshots.
2. Follow [local TLS](#local-tls) for the self-signed certificate. Open [the dashboard](https://127.0.0.1:18081/ui) and sign in with the password and a fresh code.
3. Stop the watcher with Ctrl+C. Run `python3 scripts/pilot.py down` to stop the services. Keep all local credentials for the next run. Back up the private files securely alongside a separate tested data backup.

Use `python3 scripts/pilot.py up` for a detached start with a single renewal check, or `python3 scripts/pilot.py status` to inspect the project. The launcher reuses existing files. Never regenerate missing credentials against an existing database without a recovery plan. The automated smoke and load scripts additionally require the Python dependencies from the README. The demo and generated sign-in factors are for one trusted local machine only.

## Onboard a backend

Use a fresh staging directory and project with the credentials, factors and TLS files prepared below. Keep loopback ports free. Set up only an isolated backend that can safely receive every request. The helper writes an ignored, owner-only file once and makes no network calls. Example for a disposable copy of a blog reachable from the containers, using your own origin in place of the example domain.

```bash
python -m scripts.onboard editorial-blog https://blog-staging.example.org
docker compose --env-file .env.staging --env-file .env.app-editorial-blog -f compose.staging.yml config --quiet
docker compose --env-file .env.staging --env-file .env.app-editorial-blog -f compose.staging.yml up --build --wait -d
```

- Use an HTTP(S) origin without credentials, path, query or fragment. The proxy validates this at startup. Migrate any path prefixes to upstream routing. For the bundled demo use `python -m scripts.onboard demo http://target:5001 --private-http` and substitute the generated filename. The normal pilot launcher always selects the demo.
- Clear shell overrides of `TARGET_URL`, `POLICY_APP`, `WAF_MODE` and `POLICY_ALLOW_BLOCKS` first. Reuse both env files and the same Compose project for later commands. Replace `up --build --wait -d` with `down` to stop. The demo container remains a Compose dependency.
- Confirm the application name in **Policies** and the shadow warning. Check a harmless read against the expected target. Readiness checks internal services only. Verify the certificate chain, redirects, login cookies, URL generation and any reserved management paths before expanding traffic. Run the smoke/load scripts only with the bundled target.
- Keep the upstream inaccessible to public clients. This setup still binds a single local host. It does not issue a public certificate or configure DNS.

## Investigate engine decisions

Open **Investigate** as a reviewer or administrator. New engine blocks and shadow would-blocks appear under the deployment's `POLICY_APP` with the policy revision used during analysis. Existing logs are unassigned and excluded. Use distinct application IDs when sharing SQL. Leave the unnamed local scope for a single isolated application. IP bans, rate denials and direct API simulations stay outside this queue.

The **Investigation history** chart shows seven or 30 UTC days of retained cases. Each bar separates blocks from shadow decisions. Choose a bar to open that day, including older pages. Under **Block investigations**, select a rule button or enter an exact rule ID and optional revision, then choose **Find cases**. You can also enter a revision alone. The selection persists across days, older pages and label changes. Select the active rule again to remove it. The separate search field filters the current page by method, path or rule. The label menu also applies to that page. Clear filters to return to current cases and recommendations. Counts use the latest label for the original request day, so a correction can change prior totals. Retention and the partial current day affect comparisons. The chart includes engine cases only and cannot estimate false-positive rates.

The admin and reviewer endpoints `GET /api/reviews/history?days=7` and `GET /api/reviews?day=YYYY-MM-DD` use the server's configured application. The first returns aggregate counts and the second accepts dates within the last 30 UTC calendar days.

Combine `GET /api/reviews?rule=PROFILE_UNLISTED&revision=3` with an optional UTC day and cursor. Exact rule and revision filters run before pagination within the configured application. Use uppercase rule IDs and a nonnegative revision (zero includes cases without a published policy). These filters apply to the case list. The history chart and incident export retain their application-wide scope.

The latest 200 cases display path, method, timestamp, matched rule IDs, reviewer and label. Paths can still contain personal data. Use approved independent evidence before marking a case benign or malicious. Choose uncertain when evidence is incomplete. The count beside each rule covers matches on this page, including overlap. A benign label is not proof that a specific matching rule caused a false block.

`GET /api/reviews` accepts a `before` cursor. `POST /api/reviews/<case_id>` accepts `{"base":0,"label":"benign"}` for an initial review. Corrections append a new version, require the current base and write an operator event. Stale writes return 409. Labels never change enforcement. Tables `review_cases`, `review_feedback` and `case_events` must exist before workers start. With automatic creation disabled, run the schema initializer once with the new code before rolling out workers. Back up the history with request logs and include it in retention procedures.

### Group repeated alerts

Add `group=5m` to `GET /api/reviews` for a summary of the current authorized page. The response still contains every item, count and cursor. The extra `grouping` field lists case IDs, newest and oldest timestamps, the number of visible rows and the number folded. Windows start with the newest event and extend back less than five minutes. A continuous stream cannot keep a window open indefinitely.

Only untouched, unassigned, pending cases with the same policy revision, decision, method, retained path and rule set can share a row. Reviewed, reopened, released, assigned and resolved cases stay separate, as do potentially truncated paths and cases without rules. Membership is recomputed per page and filter. The retained path omits query values and bodies. Grouping is a visual aid and does not establish that requests were identical. Apply labels and ownership changes to individual cases only.

**Traffic → ML review** starts with every matching advisory visible. Select **Group repeats** to fold matching rows within the dashboard's latest 50 logs. The setting resets on sign-out. In [mixed-label testing](public-apps.md#mixed-label-advisory-replay), benign first rows represented 269 additional positive observations. Expand a group before making a decision. Only the same source address, method, retained path, verdict, shadow decision, ML score, agreement and risk score can fold together. The newest row represents the group. Choose **Show alerts** to expand it or turn off **Group repeats**. Search still checks individual rows. A shared address may represent several users. The review counter always reports observations, and no underlying log is removed.

### Case ownership and resolution

Each review includes `workflow` with a state, owner, version and available actions. Send `POST /api/reviews/<case_id>/workflow` with `{"base":0,"action":"claim"}` using the workflow version, independent of the label version. Open cases start unassigned. Reviewers and administrators can claim work for themselves. Only the owner can resolve it. The owner or an administrator can release it. Any reviewer or administrator in the same application can reopen a resolved case for a new claim. Shared credentials cannot distinguish individuals, so use named operators.

For an incident that needs administrator attention, the owner can choose **Escalate**. This releases the owner and places the case in the **Escalated** queue. Only an administrator can use **Accept escalation** to take ownership. The administrator can then resolve the incident or release it. The timeline records both actors. Neither transition changes the label.

Every transition appends a version and records the operator in one transaction. A stale version returns 409. An unavailable action returns 403. Resolution tracks work status independently of labels, recommendations and policy. Closing a case never suppresses future detections. Include events in backups, access controls and retention.

Use `GET /api/reviews?state=mine` to see your assignments. Other state filters are `open`, `assigned`, `escalated` and `resolved`. They combine with rule, revision and day before pagination. `GET /api/reviews/<case_id>/timeline` returns the newest 25 label and workflow events with UTC timestamps, actor, event type, value and version. Pass the returned `before` cursor unchanged as a URL-encoded query parameter to read older entries. Timeline access requires the reviewer or administrator role in the same application.

### Recommendations from shadow decisions

The latest investigation page calls `GET /api/reviews/recommendations` for up to 20 suggestions. The latest 200 shadow blocks for the current application and policy revision provide examples. It needs at least three benign labels for the same method, path and rule. Any pending, uncertain or malicious case on that route anywhere in the retained shadow history for that revision suppresses advice for that route, including cases outside the page. The dashboard reports how many displayed routes are held. Choose **Review rule cases** to filter by rule and revision across routes, then inspect older pages before proposing a policy change.

Repeated requests may come from the same visitor. These counts prioritize investigation and do not estimate precision. Verify against the actual backend schema, test with independent labels and preview changes in **Policies**. The system never learns or publishes exceptions from votes. A correction or new revision changes the advice on the next reload.

## Responding to alerts

The pilot Prometheus rules include operator actions. At a minimum of 100 observations in five minutes, investigate p95 above one second for three minutes or a shadow block fraction above 10% for two minutes. Check replica health and upstream latency. Hold policy promotion if shadow blocks spike. Five benign label submissions over 15 minutes also trigger review. Corrections count as submissions, and process restarts or scrape gaps can affect the counts. Tune these starting values to the application.

In **Investigate**, download the admin incident report (`GET /api/reviews/report`). It groups retained engine cases for the configured application over the last 24 hours by revision, decision and latest label, including pending cases. It excludes request details and reviewer identities. Compare revisions and independently verify affected cases before editing or rolling back a policy. Retention can shorten the effective window. Protect downloaded reports as operational data.

### Test notification delivery

`NightwatchCaseEscalated` fires when at least one case remains in the administrator queue for 30 seconds. The authorized metrics endpoint reads the latest workflow events in its configured application. It exposes a single `nightwatch_escalation_pending` gauge without identities, paths or case IDs. On a database error that gauge is omitted and the dependency failure counter increments. A monitoring outage can make an alert disappear. Verify acceptance in the case timeline.

The pilot combines replicas with a maximum and emits one aggregate alert per isolated Prometheus stack. A newly escalated case can join an existing alert. Inspect the full **Escalated** queue, including older pages. Accepting the last handoff clears the alert on the next successful evaluations. The notification drill uses synthetic data in an internal Compose network and checks the same fingerprint for firing and resolution.

Run `python3 scripts/check_notifications.py` with Docker Compose. A disposable, internal network uses the pilot Prometheus rules, Alertmanager configuration and a local webhook. The two simulated targets are initially unavailable. The receiver rejects the first critical notification with HTTP 503, accepts the retry, restores metrics and waits for a resolution with the same alert fingerprints. The test overrides any existing destination, publishes no port and removes the test volumes. Allow several minutes for rule evaluation and retry. This drill does not contact an on-call provider.

### Opt in to an approved webhook

Notifications are disabled by default. The optional overlay routes **all active pilot alerts** to one Alertmanager-compatible webhook, including resolutions. Use a dedicated approved HTTPS integration with a trusted certificate. Alert payloads can include internal instance names, labels and operational guidance. Keep the URL in a secret manager. Never commit it or paste it into a command line. Limit operator access to the container environment, logs and persistent alert state.

After injecting `NIGHTWATCH_WEBHOOK_URL` through the environment of an authorized pilot, apply the overlay explicitly from the project root, retaining the original Compose project and environment. This can send alerts immediately.

```bash
docker compose --env-file .env.staging -f compose.staging.yml -f compose.notifications.yml up -d alertmanager prometheus
```

Verify a controlled incident and resolution in the approved receiver before relying on paging. Grouping waits five seconds, groups updates at 15-second intervals and repeats unresolved notifications every four hours. To stop forwarding, first recreate Prometheus using only the base file with `docker compose --env-file .env.staging -f compose.staging.yml up -d --no-deps --force-recreate prometheus`, then stop Alertmanager with the overlay files. Confirm both steps. Base-only pilot commands can remove the overlay configuration. Use the same pair of files for routine operation while notifications are enabled.

## Application policies

Assign a unique `POLICY_APP` such as `editorial-blog` to each backend deployment. Use lowercase letters, digits and hyphens, starting with a letter, up to 48 characters. Use the same value and shared database across its replicas. One deployment has one upstream. A request header cannot select an application. Leave `ROUTE_PROFILE` unset. Existing file profiles continue to work with management disabled.

1. Start an isolated pilot with `WAF_MODE=shadow`. Sign in as administrator and open **Policies**. Paste a [reviewed draft](public-apps.md#structured-profiles) up to 64 KiB. Keep credentials, personal information and actual user paths out of policy names. These documents persist in SQL and backups.
2. Select **Review changes**, inspect the added, changed and removed routes, then **Publish reviewed version**. Publication takes effect on the next analysis. A stale version returns HTTP 409. Save any local edits before reloading. A viewer cannot read or write the journal.
3. Select a prior version, **Preview rollback**, then publish. This creates a new revision. Version zero removes all managed constraints. The dashboard lists the latest 50 revisions. The API supports older versions via `GET /api/policies?version=1`.
4. By default, managed profiles only monitor. Set `POLICY_ALLOW_BLOCKS=1` on every replica before previewing either blocking mode. In shadow these are still forwarded. Revert to a monitoring profile before removing this flag, or the replica will be unavailable. Verify the active revision before leaving shadow. Keep a separate database for a different environment.

Each publication writes an operator event in the same transaction as its immutable version. Deployments that disable automatic schema creation must create the new `policy_versions` table with the application factory before starting workers. The staging restore drill checks this table. CI also exercises a fixture publication and rollback on the disposable stack.

## Guided local demonstration

1. Start a fresh [single-worker lab](../README.md#single-worker-python-lab) on loopback with
   the generated credentials. Keep the sample target stopped for the first part.
2. Sign in as administrator and open **Traffic**. Note the latest record. Open **Quick Test**
   beside the page heading and analyze **Book search**. In the fresh rules-only lab the verdict
   is Allow. Look for the base configuration and elapsed engine time.
3. Choose **Scanner identification**. Compare the header and the Monitor decision. Try
   **Script markup in a draft** and read the XSS finding. Choose **Reset example** after edits.
   The risk score is an engine score between zero and one. IP controls and rate counters apply
   to proxied traffic and are outside the playground. Close with Escape and check Traffic again.
4. Start `.venv/bin/python target_app.py` in another terminal. Open
   [the sample search through NIGHTWATCH](http://127.0.0.1:5000/search?q=books)
   in a second window. Refresh Traffic and locate the new request. This step exercises forwarding.
5. Sign out, stop both local processes and close the demo windows. The dashboard browser policy
   restricts scripts to the bundled dashboard code and a pinned Chart.js URL. Google Fonts and
   inline styles support the existing themes. The policy applies to the operator UI and its static
   route. The target application controls its own browser policy.

## Read the detection panels

In Grafana open **NIGHTWATCH · Traffic and health**. Decision reasons include IP denials.
Model outcomes cover requests reaching the detection engine. **Off** includes rules-only workers,
**failed** means rules handled a prediction error, and **changed** means ML changed the
pre-shadow verdict compared with the same rules and application policy. A review tag by itself
counts as unchanged. The invocation fraction includes failed attempts. Prediction latency
covers the model call, while stage latency includes feature extraction in the engine.
Quick Test stays outside these proxy measurements. Empty windows may show no data.

## Collect security events

Set `SECURITY_EVENTS=1` in the Compose environment and recreate the firewall replicas.
Have your log collector parse individual JSON lines from the firewall containers’ standard output.
Select records whose `schema` equals `nightwatch.decision.v1` and deduplicate by `event_id`.
Each record contains a UTC timestamp, application, revision, source, effective verdict, shadow verdict,
rule IDs, risk and ML review flag. IP decisions can have a null revision. The export excludes paths,
headers, addresses, bodies and playground submissions.

This optional stream reports proxy decisions before delivery to the site. Monitor
`nightwatch_event_exports_total{status="failed"}` for local write errors. A successful write
confirms local output only. Configure buffering, retention and downstream acknowledgements in
the collector. A slow stdout reader can add latency. The default setting is off.

### Rehearse Elasticsearch collection

Run `python -m scripts.check_elastic` from the repository root with the Python dependencies
and Docker available. The first run downloads the pinned Elasticsearch 8.17.10 image.
The check creates a temporary node with networking disabled, sends bulk operations through
its loopback interface using Docker exec and removes the container and temporary volume.

A fresh in-memory NIGHTWATCH app produces seven synthetic proxy decisions. A mock site
answers forwarded calls and the repeat clock is fixed. The drill rejects leaked fixture
values, indexes all seven JSON records by event ID, retries the same batch and expects
seven duplicate conflicts. It retrieves every document and compares all fields, then
checks two burst flags, one shadow block and five effective allows. Burst flags overlap
the allows. A deployment still needs an authenticated transport, delivery monitoring,
retention and a replay procedure for the chosen collector.

## Shadow mode

Optional repeat telemetry is disabled by default. In shadow only, set `SHADOW_REPEAT_LIMIT` to a reviewed count from 1 to 300. The Prometheus counter `nightwatch_shadow_repeats_total` increments for every otherwise forwardable request exceeding that many identical observations within the last 60 seconds. It never changes verdicts, creates a case or identifies a user. Known would-blocks and IP denials are excluded.

One worker tracks up to 1,024 recently used keys per app instance. A keyed digest covers policy revision, method, proxy-visible URL, decoded body and content type. Only digests and bounded timestamps are retained in the counter. Restarts, evictions and traffic distributed across workers can undercount. Different users sharing a popular input can increase the count. Use this only for local aggregate shadow measurements. See [crAPI evidence](public-apps.md#crapi-repeat-coverage) before interpreting a burst.

Keep `WAF_MODE=enforce` (the default) on protected services. For a private pilot, set `WAF_MODE=shadow` in `.env.staging` and recreate all proxy replicas. Confirm the dashboard warning on each replica. In this mode **all engine blocks are forwarded to the backend**, including critical matches. Use an isolated target or an independent layer of protection. The proxy still applies existing IP bans, rate limits and body limits. It skips automatic bans from engine findings. A client cannot switch this setting.

- The Traffic tab's **Would block** filter covers the latest 50 events. The logs API returns `shadow_verdict` for evaluated traffic. Earlier rows and direct IP denials have a null value. The effective verdict for a forwarded would-block is MONITOR.
- Compare `sum by (verdict) (increase(nightwatch_shadow_total[1h]))` with independently reviewed outcomes. A would-block count alone cannot establish false positives. The counter tracks analysis even if a later upstream request fails. Avoid retaining private paths or headers in test inputs.
- The administrator analysis endpoint simulates the engine. It never forwards traffic. To revert, restore `WAF_MODE=enforce`, recreate every replica, confirm the banner is gone and verify forwarding with a controlled staging fixture.

### WordPress shadow rehearsal

Run `python3 scripts/check_wordpress.py` with Docker Compose from the repository root. The command builds the local proxy and creates a uniquely named, disposable project. It pulls pinned WordPress, WP-CLI and MariaDB images as needed. Containers run on an internal network without published ports. A fresh database and generated credentials are used for every run. The launcher removes that project's volumes and services on exit. No existing site, customer records or public attack samples are used.

The probe starts a single rules-only NIGHTWATCH HTTP server inside the test container, publishes a two-route fixture in `known_routes` mode through the operator API and confirms shadow mode. The backend runs actual WordPress with plain permalinks. The workload includes the homepage, an article, feed, login page view, searches, [REST post queries](https://developer.wordpress.org/rest-api/reference/posts/) and heartbeat forms. It checks response content, effective verdict headers, stored shadow decisions, absence of bans and policy rollback.

| Observed on WordPress 7.2 | Result |
| --- | --- |
| Valid visitor requests | 59 of 59 returned expected content |
| Original engine decisions | 58 ALLOW, 1 MONITOR for the unlisted login page, 0 BLOCK |
| Separate incomplete form | Would block for a missing required key. Forwarded with MONITOR. WordPress returned its own HTTP 400. |
| Request records and rollback | All 60 matched. Restored the empty policy. |

[Aggregate result](wordpress-shadow.json) · This is a compatibility check with scripted inputs. The incomplete form tests forwarding and is excluded from the benign count. There are no attack labels here. Neither precision nor recall can be estimated from this run. Plugins, authenticated editing, caching, proxy failover and real visitor distributions require separate testing. Use a private, approved application copy for any broader trial.

### WordPress editor and store

Use Python 3.12 and `python3 scripts/check_wordpress.py --shop` for the extended test. The launcher downloads the [WooCommerce plugin](https://wordpress.org/plugins/woocommerce/) from WordPress.org and verifies the pinned 11.4.1 ZIP digest before streaming it into the temporary installation. Supply `--zip ../woocommerce.11.4.1.zip` for a cached copy. The WordPress services stay on the private network. No host application is needed.

CI downloads one pinned ZIP per job and rechecks the digest on every use. After transient transport errors or HTTP 408, 500, 502, 503 or 504 it retries WordPress.org twice, then tries the [official 11.4.1 release](https://github.com/woocommerce/woocommerce/releases/tag/11.4.1) once. The two archives have separate pinned SHA-256 values. Their 5,701 non-directory paths and contents matched in a local comparison. A digest mismatch, rate limit or permanent HTTP error stops the run.

The fixture creates a product and an editor with a random password. It lists the product, obtains a [cart token](https://developer.woocommerce.com/docs/apis/store-api/cart-tokens/), adds one item, updates the quantity and removes it. A separate signed-in editor flow uses a [REST nonce](https://developer.wordpress.org/rest-api/using-the-rest-api/authentication/), creates a draft, saves 1, 2, 4, 12 and 32 paragraphs and verifies the exact stored text after every edit. No orders, payments or posts are published by these workflows. During initial plugin activation the plugin can query its taxonomy table before creation. The launcher checks that the table is readable after activation.

[Heading and paragraph rehearsal](wordpress-headings.json) verified the saved draft byte for byte on WordPress 7.2 and WooCommerce 11.4.1. Of 79 benign actions, 66 were allowed, 13 monitored and zero would have been blocked. The separate malformed control still triggered. This is a scripted fixture, separate from the public replay.

The SQL comment rule originally flagged the paragraph markers. The fixture sets `WORDPRESS_BLOCKS=1`. This setting is off by default and intended only for an upstream running WordPress. For POST requests to the WordPress posts REST route with a JSON content field containing 1–32 plain paragraphs, default separators or default level-two headings (including a mix) separated by blank lines, only the balanced WordPress block delimiters are excluded from this rule. The paragraph and heading text, other fields, headers, URL and all other rules remain inspected. Unsupported blocks, malformed delimiters, adjacent blocks without a blank line, rich markup and other endpoints retain normal inspection. The application receives the unchanged body. Do not apply this setting to other backends.

[Paired editor check](wordpress-editor.json) · On two disposable WordPress 7.2 installations we replayed the same 77 benign actions and one malformed control. Previously all four multi-paragraph saves would have been blocked. With the revised parser all four became MONITOR because the partial profile does not list the editor route. No benign action would have been blocked. The malformed control was still flagged and WordPress rejected it. All 78 logs matched on each run. These checks do not measure detection on the historical SR-BH corpus.

[Earlier extended run](wordpress-shop.json) · WordPress 7.2 with WooCommerce 11.4.1 returned the expected responses on 69 benign requests. There were 61 ALLOW and eight MONITOR decisions, including the draft edit, with no BLOCK decisions. The additional incomplete form still triggered the control and was forwarded. This covers a small set of scripted flows on a fresh installation.

The fixture also sets `WOOCOMMERCE_CART_TOKENS=1`. The SQL comment rule can mistake two adjacent dashes in an opaque cart signature for a comment. On the pinned Store API cart read and three item-write routes, this opt-in setting excludes only the signature from that one rule when the header, claim layout and encoding match. All other inputs and checks remain in place. This is a format check. WooCommerce must authenticate the original, unchanged token. Leave the option off for unreviewed backends.

One of 84 carts in a 2,982-request local run contained this punctuation. All decisions and cart quantities matched. The report counts affected signatures without storing their values. A deterministic synthetic regression covers the same case when no randomly issued signature contains it.

### Concurrent visitors and isolated carts

Run `python3 scripts/check_wordpress.py --shop --concurrent` with the same prerequisites as the store test. The launcher creates a new internal project. After the sequential checks, six local sessions share three passes over the 59 visitor actions. Each client also gets a fresh cart, adds a distinct quantity, waits until all six have added items, reads its own quantity back, updates it and empties its cart. All requests go through the local threaded proxy with a 500-per-minute fixture quota. The runner verifies responses, effective decisions, contiguous log IDs and the exact counts by method, path and decision before restoring the policy.

[Local run](wordpress-concurrent.json) · All six carts retained their distinct quantities. The 213 simultaneous-workload requests produced 192 ALLOW and 21 MONITOR decisions, with 213 matching logs. The concurrent phase took 1.757 seconds, with p95 at 68.10 ms and p99 at 74.11 ms. This is a short correctness check. It uses one host, SQLite and a development HTTP server. Do not use the observed throughput to size production.

### Five-minute WordPress shadow test

Run `python3 scripts/check_wordpress.py --shop --soak` from the repository root. Add `--zip` and the path to the pinned ZIP to reuse a local download. The launcher performs the extended checks once. Then a fresh unauthenticated client cycles through homepage and post reads, search, feeds, REST requests, heartbeat forms, login page views and the product catalog. No cart mutations or draft writes are repeated during this phase. Omitting `--shop` uses the same test without the plugin or catalog.

The client issues 900 sequential requests at up to three starts per second. It checks the expected WordPress content and compares every action with the corresponding persisted ID, path, method, original decision and forwarded verdict. An unexpected block or monitor, a gap in the log or a failed rollback fails the run. The deliberate incomplete form stays outside the timed phase. The proxy uses the disposable fixture quota of 500 requests a minute, SQLite and one HTTP server. The test does not change normal deployment limits.

The [aggregate run](wordpress-soak.json) reports the timed phase separately under `soak`. Latencies measure complete requests from the internal client, excluding deliberate pacing and the final log check. These results measure compatibility on a single host. A concurrent production capacity test needs separate measurements with realistic data and a representative deployment.

### Sustained concurrent store test

Run `python scripts/check_wordpress.py --shop --long-run` for 27 windows over at least 15 minutes. Each measured request in the isolated fixture pairs client elapsed time with its own upstream duration. The timing header is injected only by the test process. Each window reports the upstream contribution to the slowest response and the upstream share of elapsed time across its slowest 1% (rounded up). An incomplete or inconsistent pair fails the rehearsal.

[Paired results for WordPress 7.2 and WooCommerce 11.4.1](wordpress-long.json) · Six paced clients completed 5,751 requests over 978.993 seconds (5.87 requests per second). Every timing pair, log and all 162 carts reconciled. There were 5,184 allows and 567 monitor decisions. Peak resident memory of the combined client and proxy process was 89.76 MiB.

Median latency was 349.27 ms and p99 was 1,213.23 ms. The slowest response took 2,299.41 ms, including 2,072.19 ms upstream. Across each window’s three slowest responses, the upstream share ranged from 68.3% to 91.7%. The remainder includes client, proxy and scheduling overhead. Other workloads shared this host. Latency was much higher than in the shorter run below. These separate runs cannot isolate a change in software performance. Repeat on a dedicated host before setting a latency budget.

Use `python scripts/check_wordpress.py --shop --endurance` for the extended variant. The loopback fixture runs 18 paced six-client windows over at least ten minutes. It requires 3,834 matching logs and verifies 108 isolated shopping carts. Each window also captures stage timings, process CPU time and peak resident memory. The sampled process includes the local clients and the proxy. The SQLite database is local to the probe. WordPress and its database run separately. This measures short-term behavior only.

[Extended store results](wordpress-endurance.json) · Over 633.904 seconds, all 3,834 logs and 108 carts reconciled. The rules-only proxy allowed 3,456 requests and monitored 378, with zero would-blocks. Every window reached six overlapping requests. End-to-end latency was 55.17 ms at p50, 69.78 ms at p95 and 75.78 ms at p99. Window two included a 1,054.59 ms maximum and the upstream stage peaked at 1,035.88 ms in the same window. Aggregate samples cannot link those two maxima to a specific request.

Peak resident memory rose from 84.58 MiB in the first window to 88.06 MiB in the last, with a maximum of 88.09 MiB. Window averages ranged from 0.032 to 0.042 CPU cores. The fixture ran on a shared local host at a paced 6.05 requests per second. This duration cannot rule out slow memory growth or establish capacity at production load.

Run `python3 scripts/check_wordpress.py --shop --sustained` on the disposable installation. The pinned local ZIP option also works. The five extensions `--scale`, `--sustained`, `--concurrent`, `--compare` and `--soak` run separately so their log ranges cannot overlap. The **NIGHTWATCH store endurance** workflow offers the same sustained run on demand.

Nine windows each use six fresh concurrent clients. Each client waits at least one second between request starts, with no catch-up bursts. Each window includes 177 visitor actions and 36 store operations. The cart barrier checks that all six distinct quantities survive overlapping activity. A window fails on unexpected status or content, a wrong verdict, a cart mismatch, fewer than two overlapping client requests or incomplete logs. The run must last at least five minutes. It verifies 213 contiguous IDs per window and compares counts by method, path and decisions before advancing the cursor. This stays below the 1,000-row log API limit. Repeated identical paths are compared in aggregate.

The report includes per-window latency percentiles and peak overlapping client calls. Whole-run latency uses individual samples. Elapsed time includes pacing and log reads, whereas latency excludes both. The initial editor and control requests are outside the timed phase. Results characterize paced compatibility on one disposable host with SQLite and a threaded development proxy. This workload cannot determine peak capacity, high availability or performance against an existing store.

[Local aggregate results](wordpress-sustained.json) · Over 317.17 seconds all 1,917 requests matched the logs, with 1,728 ALLOW, 189 MONITOR and zero would-blocks. All 54 carts passed. Each window reached six overlapping calls. At 6.04 requests per second overall, p95 was 76.56 ms, p99 was 82.65 ms and the slowest request took 1,044.94 ms. Investigate the latency tail with representative traffic before setting a service objective.

### Connection reuse experiment

Repeat the store scale test with `--pool` to share up to 24 idle upstream connections across isolated visitor sessions. This switch applies only to the disposable HTTP fixture. The probe checks the same cart and request totals in each mode. Separate loopback tests verify cookie and authorization isolation. [Four local scale runs](store-transport.json) verified 11,928 requests and 336 carts in the order off, on, on, off. Three of four paired 24-client windows had higher p99 with reuse, so the deployed proxy retains the existing per-request transport.

### Reuse upstream HTTPS connections

For a fixed HTTPS origin that authorizes each request independently, set `UPSTREAM_TLS_REUSE=1` in the WAF environment. The staging Compose service accepts the same setting. The default is `0`. Recreate the WAF workers after changing it. Use `0` for backends that bind user identity to a connection, or to return to per-request connections. Rotate the workers when replacing a trusted CA in place.

Each serving thread can reuse one connection to the configured origin for direct GET and HEAD requests without a body. It checks the prepared request headers after Requests applies credentials. Cookie, authorization and application-specific headers select the ordinary transport, as does an outbound proxy. Each visitor request gets its own cookie jar. The adapter rotates on the next eligible read after 60 seconds, a fork or a change in trust settings. Upstream read timeouts and certificate checks apply in both modes.

The [loopback results](upstream-tls.json) cover 24,000 requests for a 1,664-byte catalog response. Timings cover buffered upstream forwarding. At each concurrency, eight windows of 1,000 requests ran in the order off/on/on/off and on/off/off/on. Each cell gives the median of four window percentiles in milliseconds.

| Concurrent clients | p50 off → on | p95 off → on | p99 off → on | TLS connections per window off → on |
|---|---:|---:|---:|---:|
| 1 | 0.939 → 0.305 | 1.024 → 0.356 | 1.096 → 0.394 | 1,000 → 1 |
| 4 | 2.388 → 1.292 | 3.200 → 2.096 | 3.793 → 2.596 | 1,000 → 4 |
| 12 | 7.450 → 3.905 | 9.374 → 7.629 | 16.011 → 13.495 | 1,000 → 12 |

Run `python -m benchmark.upstream_tls --compare --clients 4 --requests 1000` and repeat with `--reverse`. Substitute 1 and 12 for the other windows. The fixture checks each response body, status, cookie header and upstream request count. The earlier WordPress endurance study used HTTP.

To measure a working store, run `python scripts/check_wordpress.py --shop --https-catalog`. The optional `--zip` argument accepts the pinned local WooCommerce package. The rehearsal builds a private WordPress installation, runs the editor and cart checks, enables Apache TLS inside the temporary container and passes its public certificate to the probe. Each of four clients reads the same public product list. Apache logs reconcile the response count, status and number of requests that opened a connection for each window.

Two fresh WordPress 7.2 and WooCommerce 11.4.1 installations returned the expected product on all 1,600 timed reads. Each installation ran eight windows of 100 reads. The table gives median window percentiles. Each 100-read window used 100 TLS connections with reuse off and four with reuse on.

| Installation | p50 off → on (ms) | p95 off → on (ms) | p99 off → on (ms) |
|---|---:|---:|---:|
| First | 23.26 → 20.60 | 26.91 → 23.21 | 28.54 → 24.46 |
| Second | 24.17 → 21.20 | 27.46 → 24.12 | 28.81 → 26.78 |

The [per-window results](woocommerce-https.json) cover direct forwarding, including local network time, TLS, Apache, PHP and the database. The earlier multi-minute endurance measurement included the full WAF pipeline, mixed routes and cart traffic. Its p99 requires a separate like-for-like endurance comparison.

### HTTPS cart and checkout latency

Run the following commands on the same host. Each creates a fresh, private WordPress store with one virtual product and an offline cash-on-delivery gateway. Add `--zip PATH` to use the pinned WooCommerce package from a local cache.

```sh
python3 scripts/check_wordpress.py --shop --https-checkout
python3 scripts/check_wordpress.py --shop --https-checkout --reuse-first
```

Four concurrent guest shoppers each open a cart, add a quantity, read their token-protected cart and submit an order. The fixture verifies each receipt against WooCommerce's saved order ID, shopper, product, quantity, total, status and payment method. Apache access logs independently verify one request per step. Reports contain aggregate timings and counts. Each installation runs eight windows of 24 shoppers, split evenly between the transport settings. The second command reverses the window order.

Four fresh installations of WordPress 7.2 and WooCommerce 11.4.1 reconciled 768 orders and 3,072 timed requests. Each cell below gives forwarding latency in milliseconds with TLS reuse off → on. Each percentile uses all 96 observations of that step and setting on that installation.

| Installation | Empty cart p50 | Checkout p95 |
|---|---:|---:|
| 1 | 29.03 → 25.35 | 156.70 → 157.46 |
| 2 | 28.72 → 25.42 | 173.09 → 156.32 |
| 3 | 37.95 → 31.66 | 239.39 → 223.96 |
| 4 | 34.16 → 29.77 | 148.21 → 196.89 |

With reuse enabled, each window opened four TLS connections for 24 empty-cart requests. All 24 token-bearing reads, 24 cart writes and 24 checkout writes in each window opened their own connections. Empty-cart medians improved in all four installations. Checkout p95 varied in both directions.

Installations 3 and 4 also matched each proxy timing to the Apache service time for the same request. For the five slowest checkouts per setting, Apache accounted for 98.00% and 97.33% of elapsed time on installation 3 (off and on), and 96.95% and 64.57% on installation 4. This is the sum of Apache durations divided by the sum of the paired forwarding durations. Profiling PHP order creation and database time would distinguish the costs inside Apache. Shipping calculations, external payment processing and the rest of the WAF pipeline require separate measurements. [Per-installation and per-window results](woocommerce-checkout.json)

### Profile WooCommerce order creation

The checkout fixture can time the exact Store API call to `create_order_from_cart()` inside the disposable WordPress container. Start with the ordinary checkout rehearsal as a control, then run the following commands. Repeat each mode with `--reuse-first` to reverse the order of transport settings. Each invocation installs a fresh store. The optional `--zip PATH` uses the locally cached, digest-checked WooCommerce package.

```sh
python3 scripts/check_wordpress.py --shop --https-checkout
python3 scripts/check_wordpress.py --shop --https-checkout --profile-order
python3 scripts/check_wordpress.py --shop --https-checkout --profile-order --profile-db-server
```

The PHP probe runs only for synthetic checkout POSTs in the temporary SSL virtual host. It measures elapsed time and Apache worker process CPU from PHP script entry to the start of shutdown, and around the nested draft creation call. WordPress query timers measure elapsed time around database calls. PHP process CPU includes native extensions and can overlap a query timer. Adding CPU and query durations would double-count some time.

The optional MariaDB probe enables statement profiling on the checkout's own database connection just before draft creation and disables it immediately afterward. It checks each history entry against the corresponding WordPress query in order, using the statement prefix when MariaDB truncates the text. The collector fails on a missing or unmatched query, including a history exceeding the 100-statement fixture limit. Statement durations include time spent waiting inside MariaDB. The exported JSON contains aggregate counts, durations and fixed operation labels. WordPress retains query text in request memory during instrumentation.

**Six fresh installations reconciled 1,152 orders across 4,608 timed requests.** Two ran as controls, two recorded PHP and WordPress query timings, and two also enabled MariaDB statement profiling. Every mode used four guest shoppers concurrently. Each installation produced 96 orders per transport setting. The table gives the range of medians across the four groups from the two WordPress-profiled installations.

| Scope | Elapsed | PHP worker CPU | WordPress query time | Queries |
|---|---:|---:|---:|---:|
| Checkout PHP request | 78.6–80.1 ms | 51.1–51.8 ms | 31.1–32.2 ms | 295 |
| Create draft from cart | 13.7–14.8 ms | 4.4–4.5 ms | 10.5–11.5 ms | 78 |

Across those groups, query time accounted for 75.0–78.0% of draft elapsed time and 37.8–40.5% of checkout PHP elapsed time, using sums over the same requests. In the two MariaDB-profiled installations, median server statement time per draft was 9.5–10.3 ms. Across each group, MariaDB accounted for 79.5–80.2% of the matched WordPress query interval.

The draft averaged eight inserts into order metadata and nine into item metadata. Together these writes consumed 35.6–37.1% of draft query time in the WordPress-profiled runs. Tracing these writes to their WooCommerce callers would show which cart or order fields trigger each insert. The larger checkout also has substantial PHP CPU time outside draft creation.

Instrumentation collects query timing and optional server history. Median checkout forwarding was 82.8–85.7 ms in the controls, 85.9–86.9 ms with WordPress profiling, and 87.9–90.0 ms with both profilers. These separate installations ran on a shared host with a virtual product and offline payment. [Aggregate measurements by installation and transport setting](woocommerce-order-profile.json)

### Higher concurrency on the store fixture

Run `python3 scripts/check_wordpress.py --shop --scale` to compare unpaced batches of 6, 12 and 24 clients, then repeat in reverse order. Each group of six adds 177 visitor actions and 36 cart operations. The disposable quota rises to 3,400 for this mode only. Each batch must reach its intended overlap, preserve every cart quantity and reconcile all requests before the next batch. The on-demand endurance workflow also runs this comparison.

[Local measurements](wordpress-scale.json) · All 2,982 decisions matched, including 84 isolated carts. The initial 70 checks and log reads are outside the timed windows. Columns show the ascending and descending passes in that order.

| Clients | Requests per second | p95 (ms) | p99 (ms) | Average CPU cores | Sampled peak RSS (MiB) |
|---:|---:|---:|---:|---:|---:|
| 6 | 159.59 / 145.92 | 51.19 / 52.93 | 57.51 / 60.51 | 0.597 / 0.587 | 96.73 / 126.24 |
| 12 | 186.37 / 173.26 | 90.83 / 111.94 | 136.10 / 154.67 | 0.930 / 0.949 | 104.94 / 126.34 |
| 24 | 183.36 / 186.48 | 250.29 / 227.46 | 629.46 / 501.21 | 0.970 / 0.942 | 121.74 / 125.38 |

Throughput changed little from 12 to 24 while tail latency rose sharply. CPU time and resident memory cover the client and threaded proxy together in one Python process. RSS is sampled every 50 ms, and the process retains memory across windows. WordPress and its database run separately. These short runs cannot isolate the bottleneck or predict a production limit.

The scale report now includes per-window `stage_ms` percentiles. Each request must contribute a timing for IP checks, policy loading, engine analysis, durable logging and upstream handling. The protected Prometheus metric `nightwatch_stage_seconds` uses the same five fixed stage names. It includes failed calls, and skipped stages have no observations. For example, use the following query to locate slow stages. Percentiles from different stages cannot be added.

```promql
histogram_quantile(0.95, sum by (le, stage) (rate(nightwatch_stage_seconds_bucket[5m])))
```

#### Correlate a slow request

Set `TRACE_PERCENT=1` for a one percent sample, or use an integer up to 100 on a disposable stack. Recreate both workers and enable INFO logs. At zero (default), forwarding behavior is unchanged. When enabled, the proxy removes client and upstream `traceparent`, `tracestate`, `baggage` and `X-Nightwatch-Trace-Id` values even for unsampled traffic.

For sampled requests, match the returned `X-Nightwatch-Trace-Id` to the `proxy_trace` JSON log and the W3C `traceparent` sent to the application. The proxy starts a fresh trace. A tracing-aware backend can continue it. The log contains generated IDs, status, total and executed stage durations in microseconds. No paths, customer IDs or headers are included in that record. Trace IDs are correlation hints only. Set retention and limit log access before enabling sampling. No external collector is configured.

#### SQLite write contention

[Paired local measurements](wordpress-performance.json) show 24-client storage p99 at 835 / 736 ms before and 117 / 104 ms after serializing log writes per Flask application process. End-to-end p99 fell from 896 / 793 to 198 / 205 ms, and throughput rose from 171 / 171 to 188 / 180 requests per second. The median rose from 82 / 79 to 123 / 130 ms. At six clients end-to-end p99 also increased, with more time in WordPress forwarding. Each configuration completed two windows per level on the same machine. Two other attempts stopped on unexpected cart decisions and are excluded from timing comparisons.

The second change reuses a parameterized counter update and reads the category JSON only when categories change. It runs on SQLite and PostgreSQL. This final run also included the cart punctuation setting. All 2,982 requests and 84 carts reconciled again.

| Clients | Baseline p99 (ms) | Final p99 (ms) | Final p50 (ms) | Final requests per second |
|---:|---:|---:|---:|---:|
| 6 | 62 / 62 | 61 / 65 | 37 / 42 | 154 / 138 |
| 12 | 136 / 132 | 106 / 104 | 57 / 62 | 193 / 182 |
| 24 | 896 / 793 | 214 / 240 | 116 / 115 | 193 / 190 |

At 24 clients storage p99 improved further to 81 / 90 ms. Upstream p99 rose to 148 / 171 ms. End-to-end p99 was higher than in the serialization-only run, and the median remained higher than baseline. These measurements cover the SQLite lab only.

A writer obtains a connection before waiting. Each request still commits its log, optional review case and counters together before forwarding. There is no background buffer. The lock is local to one process. PostgreSQL and other workers retain their own database concurrency controls. Repeat under the intended deployment mix before choosing an operating limit.

### Compare shadow policies on WordPress

Run `python3 scripts/check_wordpress.py --shop --compare` to compare two revisions against the same freshly provisioned store. Each pass starts signed out, with the same 59 visitor requests, 12 valid REST pagination requests and five policy controls. The assigned labels come from the scripted actions. Both rounds verify actual WordPress responses, compare returned post IDs for pagination, check every logged decision and confirm the application and revision. The launcher restores the original empty policy afterward.

The baseline omits `query.offset`. The candidate allows one decimal offset only when `rest_route` selects the posts collection. Both the field and its selector must be declared in `limits` with a maximum of one. The condition compares decoded query values exactly and applies only when the dependent field is present. Use public routing constants. Never put personal data or secrets into a policy.

```json
{
  "GET /": {
    "limits": {"query.rest_route": 1, "query.offset": 1},
    "numeric": ["query.offset"],
    "query_requires": {"query.offset": {"query.rest_route": "/wp/v2/posts"}}
  }
}
```

This minimal example omits other fields supported in the fixture. Review the full application contract before deployment. The script checks a nonnumeric offset, a missing heartbeat field, an absent selector, a different collection and a repeated offset. The first two must return HTTP 400 from WordPress. All five must be flagged in shadow mode. They test application constraints and cannot establish malicious recall.

[Observed local results](wordpress-compare.json) · Of 71 valid actions per revision, 12 would have been blocked by the first policy and zero by the candidate. The login page remained MONITOR. All 152 comparison logs matched, all five controls stayed flagged and the original policy was restored. The scripted cases deliberately emphasize pagination. They cannot estimate how often it occurs on another site.

## Run an isolated stack

Use Python 3.12, Docker Compose v2 with environment-backed secrets and the virtual environment from the README. Run from the repository root. Keep the project name separate from the SQLite lab.

```bash
python scripts/setup_staging.py
python scripts/setup_tls.py
python scripts/setup_mfa.py
docker compose --env-file .env.staging -f compose.staging.yml config --quiet
docker compose --env-file .env.staging -f compose.staging.yml up --build -d --wait
docker compose --env-file .env.staging -f compose.staging.yml ps
```

The first command creates a private file and refuses to overwrite it. Reuse the same file after restarting the stack. The database volume retains its initial credentials. Keep the file out of Git, images, logs, screenshots and support messages. A shell environment variable can override the file. Use a clean shell and leave `TARGET_URL` unset for these tests.

### Local TLS

The second setup command requires OpenSSL 3 or newer. It generates a private 30-day certificate for localhost and 127.0.0.1 without modifying system trust. The three published staging ports require HTTPS. Nginx terminates TLS 1.2 or 1.3. Connections inside the isolated Docker network use HTTP. Staging tests trust the local certificate explicitly.

```bash
curl --cacert .tls/server.crt https://127.0.0.1:18080/readyz
```

Browsers will report an untrusted issuer by default. Use an isolated browser profile with the local certificate trusted for testing, or supply an appropriate trusted certificate chain and private key at `.tls/server.crt` and `.tls/server.key`. Keep keys private. For rotation, stop the stack, move the old directory to secure storage outside the repository, repeat the TLS setup step and recreate the edge. Update the client trust file. Plan managed issuance and renewal for a real domain before any rollout.

For automatically managed loopback certificates on macOS or Linux, run `python scripts/renew_tls.py --watch` alongside the running Compose project. It checks every 12 hours and rotates within seven days of expiration. Use the same `COMPOSE_PROJECT_NAME` for setup and renewal. A single check omits `--watch`. Test rotation with `--force` on a disposable project. Nginx checks its configuration before reloading. The script tests a fresh HTTPS handshake and restores the prior files on failure. Monitor the foreground process for errors.

Previously generated certificates without a management marker are left alone. The watcher refuses changes to a managed pair. Browsers that trusted the old self-signed certificate need the new one. This does not issue publicly trusted certificates or install a background service.

| Interface | Address | Use |
| --- | --- | --- |
| Traffic | [Search demo](https://127.0.0.1:18080/search?q=books) | Nginx balances two replicas with two workers each |
| Operator | [NIGHTWATCH](https://127.0.0.1:18081/ui) | Sign in as admin with ADMIN_PASSWORD |
| Metrics UI | [Grafana](https://127.0.0.1:13000/d/nightwatch) | Sign in as admin with GRAFANA_PASSWORD |
| Process check | [Health](https://127.0.0.1:18080/api/health) | A worker is answering |
| Dependency check | [Readiness](https://127.0.0.1:18080/readyz) | SQL blocklist read and Redis ping succeed |

Nginx replaces the client IP and listener headers. Only the operator listener serves management routes. The traffic listener does not serve the dashboard. NIGHTWATCH reserves its own route names, so check for upstream path conflicts before deployment. The WAF container trusts the internal network and must never publish port 8000. The loopback ports are separate web origins. Restrict access to the host.

## Operator access

Staging requires a password and a six-digit time-based authenticator code. Run `python scripts/setup_mfa.py` once on an existing setup before recreating the stack. In a trusted local environment, import only the matching Base32 value from the private `.env.mfa` into each account's authenticator (30 seconds, six digits, SHA-1). Keep seeds and passwords separate. Do not share either file. The generated staging files and smoke client are for an isolated exercise on a trusted machine.

The server accepts a clock difference of one interval. SQL persists the last accepted time step per role in the default setup. Wait for a fresh code between logins, smoke tests and benchmarks. To recover a lost factor, rotate its seed and the JWT key, recreate all workers and enroll the replacement privately. After restoring older database state, rotate credentials before resuming operations. The SQLite lab keeps password-only sign-in unless `REQUIRE_MFA=1` and the matching secrets are set.

New staging files include a read-only `viewer`. For existing installations, set a unique 12–72 byte `VIEWER_PASSWORD` and recreate the WAF. Omitting it disables that account. Grafana uses separate credentials.

| Capability | Viewer | Reviewer | Admin |
| --- | --- | --- | --- |
| Dashboard, logs, rules, model report, rate settings, blocklist and daily stats | Read | Read | Read |
| Investigate cases, see recommendations and submit labels | Denied | Allowed | Allowed |
| Export incidents, inspect operator audit or manage policy | Denied | Denied | Allowed |
| Record analysis, query reputation, block or release sources | Denied | Denied | Allowed |
| Refresh or revoke own token | Allowed | Allowed | Allowed |

Reviewer access requires a named account. The server records each successful label with the actor and role. Labels do not change enforcement.

Viewers and reviewers see IPs, paths, user agents and block reasons. Only grant access to authorized personnel. Use individual identities, MFA and audited access before onboarding customers.

Redis shares session IDs between workers. The lab keeps up to 4,096 in memory. A missing ID requires a new login and a store outage returns 503. Tokens expire after an hour by default. Refresh consumes the previous ID and logout revokes it server-side. Sign in again after upgrading. Rotate the JWT key across workers to end all sessions.

### Named operators

Use `python -m scripts.operators alice=admin robin=reviewer sam=viewer` in a fresh checkout with the project virtual environment. Supply different passwords through the interactive prompts. This creates an owner-only `.env.operators.json` with bcrypt hashes, unique TOTP seeds and account versions. Treat it as secret material. Provision each user privately with only their own seed. Never send the file to operators or put it in an image.

Mount this file read-only at the path named by `OPERATOR_FILE` on **every** instance. A staging overlay is included.

```bash
docker compose --env-file .env.staging -f compose.staging.yml -f compose.operators.yml config --quiet
docker compose --env-file .env.staging -f compose.staging.yml -f compose.operators.yml up --build --wait -d
```

Ensure the container UID 1000 can read the mount using a scoped secret mount or ACL. Keep the file private. Use the same overlays for restarts. The pilot launcher and smoke scripts assume the default accounts. Use a separate disposable project for those tests.

- Named mode replaces shared sign-ins and requires MFA on every login. The staging base file still requires its setup variables. Only the named accounts authenticate. A missing or invalid configured directory stops startup.
- The server tracks one consumed TOTP step per username. The policy journal and operator audit log record the authenticated username. Use stable names of up to 16 characters. Do not recycle identities.
#### Change one named account

In a private working directory with the current `.env.operators.json`, run one of these commands from the trusted project checkout.

```bash
python -m scripts.operator_update add pat --role reviewer
python -m scripts.operator_update role robin --role viewer
python -m scripts.operator_update rotate robin
python -m scripts.operator_update revoke robin
python -m scripts.operator_update remove robin
```

Each command prepares a new owner-only `.env.operators.next.json` and refuses to overwrite an existing file. It preserves other accounts and requires at least one administrator. **Revoke** invalidates existing sessions by changing the account version. The user can sign in again. **Remove** disables access. **Rotate** replaces both the password hash and authenticator seed. Enroll added and rotated users privately.

Changes take effect only after replacing the secret and recreating **every** worker. For urgent revocation, isolate outdated replicas immediately. Verify the old session is rejected on each instance and check that another administrator can still sign in. Keep one authoritative directory and avoid concurrent edits. Never roll back to a file with previously revoked account versions.

### Optional single sign-on

Keep the provider disabled until you have a dedicated operator HTTPS origin, shared Redis and named accounts. The optional integration supports one [OpenID Connect provider](https://openid.net/specs/openid-connect-core-1_0.html) using an authorization code, [PKCE S256](https://www.rfc-editor.org/rfc/rfc9700.html), client secret basic authentication and a pinned RS256 public key. Configure a confidential web client with exactly one registered callback. Use separate operator and traffic hostnames. Keep query strings out of all access logs.

Store a private `.env.oidc.json` beside the operator file. Replace the illustrative values with trusted provider settings. Put only public verification key material in `public_key`. The provider must return a fresh ID token with a single client audience and an exact `acr` value that your organization has confirmed requires MFA.

```json
{
  "issuer": "https://id.example.invalid",
  "authorization_endpoint": "https://id.example.invalid/authorize",
  "token_endpoint": "https://id.example.invalid/token",
  "redirect_uri": "https://ops.example.invalid/auth/sso/callback",
  "client_id": "nightwatch",
  "client_secret": "replace-privately",
  "public_key": "replace-with-PEM-public-key",
  "acr": "replace-with-provider-mfa-class",
  "subjects": {"provider-subject-id": "robin"}
}
```

Use `-f compose.staging.yml -f compose.operators.yml -f compose.sso.yml` together with the staging environment file. Ensure UID 1000 can read both secret mounts. Direct deployments set `OIDC_FILE` and `OPERATOR_FILE` on each replica. The pilot's internal networking may require separately approved outbound access to the token endpoint. No external service is included.

The configured token endpoint must return HTTP 200 and UTF-8 `application/json` within 64 KiB after decoding. An error response, duplicate key, redirect, timeout or malformed payload aborts that sign-in. Start a new flow after correcting a provider error.

Mapped operators use **Sign in with SSO**. Their password login is disabled. The local directory supplies roles. Keep a separate, unmapped MFA administrator for recovery. State expires after five minutes and is consumed once across replicas. Provider tokens stay server-side. The local session expires after at most ten minutes, cannot refresh and is bound to the provider mapping and account version. Logout ends the local session. Provider-side logout and instant deprovisioning are separate operations.

To remove an operator, remove both the mapping and the named account, then replace all workers. Removing only the mapping restores local password access. Coordinate public key rotation across all replicas. Test against an approved provider before deployment. Automated checks use ephemeral keys and synthetic identities.

### Operator audit log

Administrators can call `GET /api/audit?limit=50` and page back with `before=<oldest returned id>` (maximum 200 records). The table stores UTC time, authenticated account and role when known, action, status and the target IP of successful manual blocklist changes. Those changes share a transaction with their audit entry. Login, refresh, logout and API access denials are also recorded. Failed logins use an anonymous actor. There are no submitted names on failed logins, credentials, tokens, OTPs, request bodies or free-form reasons in these events.

This local log omits routine reads, infrastructure failures and external Grafana activity. It is mutable by database administrators. Define retention and export events to an independently controlled store before relying on them for compliance.

## Verify a clean deployment

Run once against a **fresh, disposable** stack, before sending other traffic. The smoke test creates 40 requests in one rate window, expects exactly 30 forwards and ten denials, checks persisted totals and query privacy, releases the test source and verifies another forward. It compares the Grafana panel IDs, titles and queries with the checked-in dashboard and reads a Prometheus counter through Grafana. Do not run it against a shared instance. If the source already has traffic, allow the window to expire and check the blocklist first.

```bash
python scripts/check_staging.py
```

PostgreSQL holds the logs, UTC-day summaries and active IP blocks. The API analysis endpoint also writes to these summaries. The Prometheus request counter covers proxy traffic only. Redis runs an atomic per-source rolling window on its own clock. A separate budget allows 12 login attempts per source per minute. Redis restart resets those windows. An active SQL block survives. Operator lookups leave quotas unchanged. An operator release clears the matching proxy window.

### Single-host failover drill

On a fresh disposable stack, substitute `python scripts/check_staging.py --failover` for the normal smoke command. It **stops each firewall replica in turn**, sends four demo requests through the other replica, checks an existing operator session and the exact SQL counter change, then brings the stopped service back. Keep the same Compose project name and environment as the start command. The regular smoke command does not stop containers.

During each stop, outage, restart and settling interval, a second client samples HTTPS readiness with a 250 ms pause between responses. The drill fails if a sample times out, returns a non-ready result or the measurement is incomplete. It reports the count, errors and maximum response time. A local rehearsal observed 69 samples per transition and no failures, with maxima of 41.3 ms and 21.9 ms. Sampling can miss short interruptions. See the [read-only node replacement check](private-pilot.md#observe-a-single-node-replacement) for the separate cluster exercise.

Nginx balances two Gunicorn services and retries eligible connection failures against the other service. The staging [connection timeout](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_connect_timeout) for the two local firewall replicas is 750 ms. The Grafana connection timeout stays at three seconds. The drill reports the slowest request during each replica outage. Review these measurements before choosing timeouts for a different network. It does not opt into resending non-idempotent requests already sent to the first service. Prometheus scrapes both replicas. An in-flight request can still fail. This drill checks the data path after a stop and does not establish zero downtime. The host, edge, Redis, PostgreSQL and demo target remain single points of failure. A redundant hosting platform and independently redundant dependencies are required for a high-availability deployment.

### Failure behavior

- When Redis or SQL is unavailable during enforcement, NIGHTWATCH responds with 503. There is no per-worker fallback. Check container health, connection limits, storage and credentials, then recheck readiness and the demo route.
- Readiness does not check upstream reachability or prove that the database is writable. Investigate 502 and 504 responses at the upstream. Health probes do not consume the traffic budget.
- A missing ML bundle leaves the lab in rules-only mode. Prediction errors preserve rule scores. Staging deliberately disables ML. The synthetic model has not met the [promotion criteria](evaluation.md).
- Prometheus uses its own token on the internal network. The edge does not expose `/metrics`. The [rules](../monitoring/alerts.yml) cover scrape failures, dependency errors and sustained 5xx rates. Connect an alert receiver before relying on notifications. Metric labels exclude paths, IPs and payloads.
- Logs still contain IPs, request paths and user agents. The SQL request log drops query strings. Developer tools and upstream services may retain their own logs. Set retention and redaction policies before collecting sensitive traffic.

## Verify dependency outages

Run `python -m scripts.check_dependencies` from the repository root. It creates a new private Compose project with temporary credentials and no published ports. Both proxies handle a synthetic search and a readiness check. The drill stops PostgreSQL, tests both proxies, restarts PostgreSQL and repeats for Redis. It always attempts to restart the stopped dependency before cleanup.

During each outage, both probes must receive HTTP 503 with a generic failure response, and the target must receive no additional traffic. After each restart both proxies must recover. Six successful searches must match the target log, database and daily counters. The reported time includes startup, health checks and verification. Redis restart loses volatile sessions and quotas. Run this drill only with its disposable services. It tests a single host.

## Measure throughput locally

Use a fresh test window and the disposable backend. The temporary quota below is specific to this capacity test. Restore the default immediately afterward. The script accepts no custom destination and verifies the verdict and returned search value for each request.

```bash
RATE_LIMIT_REQUESTS=1500 docker compose --env-file .env.staging -f compose.staging.yml up -d --wait waf peer
python -m benchmark.local_capacity
docker compose --env-file .env.staging -f compose.staging.yml up -d --wait waf peer
```

Wait for the one-minute test window to expire before sending normal traffic. The result includes both network hops and database writes. Compare runs on the same host using the same worker count, policy, payload and database size.

### Isolate the database path

Run `python -m benchmark.storage` from the project environment. A temporary SQLite database receives 200 warm-ups and 2,000 timed requests. Each sample checks a current IP decision, reads the latest active policy and commits the request and daily counter together. All 2,200 records must reconcile. The run excludes HTTP, rule evaluation and upstream time.

In two local passes before and after the query changes, median time fell from 0.57 / 0.56 ms to 0.39 / 0.40 ms. P95 changed from 0.87 / 0.72 to 0.53 / 0.60 ms. SQL statement definitions are reused. Live bans and policy revisions are still read on every request. These figures describe a single local process.

### Sustained HTTPS check

Use the built-in echo target with no other traffic, the two default replicas and the default 60-second window. Leave the upstream URL unset. Wait a minute after other traffic. The command below temporarily raises the single-source quota on the disposable stack and restores it on shell exit. Use a POSIX shell.

```bash
(
  set -e
  export COMPOSE_FILE=compose.staging.yml
  trap 'docker compose --env-file .env.staging up -d --wait waf peer' EXIT
  RATE_LIMIT_REQUESTS=4000 docker compose --env-file .env.staging up -d --wait waf peer
  python -m benchmark.sustained
)
```

The preflight checks four known demo responses. The test schedules 50 requests per second for 180 seconds across the home page, search, a data query and a JSON echo with dummy data. Each attempt opens a new HTTPS client with certificate verification. At most six requests can be in flight. Late slots are skipped and counted. There is no configurable destination.

The process exits unsuccessfully on missed slots, unexpected verdicts, incorrect responses, request errors or a mismatch between the day's SQL counter change and the number of completed attempts. It reports per-minute latency percentiles and errors. Latency starts when a worker begins a request. Counters reset at UTC midnight. After the test, wait at least 60 seconds before sending regular traffic so the Redis window clears.

Before adding a second replica, a local Docker Desktop ARM64 run with two workers, rules only and no application profile completed all 9,000 scheduled requests. PostgreSQL recorded exactly 9,000 additional decisions. A subsequent same-server restore matched all three tables.

| Minute | Successful requests | Missed slots | p50 | p95 | p99 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 | 3,000 | 0 | 7.71 ms | 9.51 ms | 11.54 ms |
| 2 | 3,000 | 0 | 7.73 ms | 9.62 ms | 11.52 ms |
| 3 | 3,000 | 0 | 7.85 ms | 9.88 ms | 11.99 ms |

The earlier 739 requests/s figure came from a short HTTP burst on one route before TLS. It cannot be compared directly to this paced HTTPS run. This checks one operating point on a single machine. Select a target based on the intended customer's peak traffic and latency budget, then test long enough to observe saturation, resource growth and recovery.

## Rehearse a database restore

After the smoke test, stop sending traffic to the disposable stack. Leave PostgreSQL running. The drill creates a private archive inside the database container, restores it into a new temporary database on the same server and compares all rows of the request log, daily totals, MFA counters, operator events, blocklist, policy revisions, review cases and feedback. It removes the temporary database and files on exit. Concurrent writes may cause the comparison to fail.

```bash
docker compose --env-file .env.staging -f compose.staging.yml exec -T db sh < scripts/check_restore.sh
```

After the policy smoke test (`scripts/check_staging.py --failover --policies` on a fresh shadow fixture), run `python3 scripts/check_recovery.py` in the same Compose project. The second drill streams the backup directly to a separate container using the running database image, no network and a fresh 512 MiB memory-backed data directory. It compares ordered rows across eight tables and checks six ID sequences, then rolls back a test write in the recovered instance and removes it. Use only synthetic staging data. The reported time includes startup, dump, restore and verification on one machine. It excludes provisioning infrastructure or recovering service.

GitHub Actions runs both drills on synthetic data. A production recovery plan still needs independent backup storage, retention, a restore on a clean host and measured recovery targets. Redis quota windows are outside the PostgreSQL archive.

### Scheduled encrypted snapshots

On a disposable pilot after the policy test, run `python3 scripts/backup.py drill`. This uses a fresh temporary password and repository, compares a restored snapshot with the eight staging tables and six sequences, then exercises archive-only recovery. It removes the temporary repository. **Do not use the drill to retain backups.**

For a persistent Linux pilot use a dedicated, protected repository on separately managed mounted storage. Use a trusted local Docker daemon, a private checkout and a dedicated account. Configure these absolute paths outside the checkout. Keep the key on a different filesystem from the repository and escrow a separate protected copy. Loss of the password can prevent recovery.

- `NIGHTWATCH_REPOSITORY` points to a dedicated existing directory, initially empty, writable by the service account. Use one repository per pilot.
- `NIGHTWATCH_KEY_FILE` points to a private file containing a long, random restic password. Use mode 0600 or 0400. Provision it through a secret manager. Never commit or log it.

Run `python3 scripts/backup.py init` once. Run `python3 scripts/backup.py save` with the same Compose project as the staging database. The one-shot client streams a custom PostgreSQL dump directly into restic. A failed dump causes the job to fail. Only the database is included. Maintain separate protected recovery procedures for operator credentials, deployment settings, TLS and other services.

Use `python3 scripts/backup.py verify` on a clean recovery machine with the same repository and password file, the trusted checkout and Docker. No source database, staging environment file or production listener is required. It reads all repository data, restores the latest NIGHTWATCH snapshot to a fresh network-isolated PostgreSQL instance, checks table readability and rolls back a test insert. The instance is removed afterward. For larger deployments size the memory-backed test volume beyond its 512 MiB fixture default. A successful check does not switch production traffic.

The optional [systemd timer](../deploy/backup/nightwatch-backup.timer) and [service](../deploy/backup/nightwatch-backup.service) assume a checkout in `/opt/nightwatch`, a `nightwatch-backup` account with Docker access, a mounted `/mnt/nightwatch-backups`, the `nightwatch` repository beneath it and a password file at `/etc/nightwatch/backup.key`. Docker access is privileged. Match the project name and paths to the pilot before installing both units. After a successful manual save and restore, reload systemd and enable the timer on the backup host. It schedules 02:15 UTC daily and catches up after downtime. The mount assertion prevents a missing mount from silently redirecting backups to local disk.

Monitor job failures, snapshot age and storage capacity. No snapshots are automatically deleted. Set an explicit retention policy, protect independent copies from deletion and measure recovery on separate hosts. The local test cannot establish off-host durability.

## Stop or roll back

```bash
docker compose --env-file .env.staging -f compose.staging.yml down
```

This preserves the database volume. Reverting a Git commit changes tracked files only. Before any real rollout, retain a known-good image digest, deployment settings and a tested data backup. To roll back, drain traffic, restore the previous image and compatible configuration, check schema compatibility, then repeat health and proxy checks before resuming traffic.

## Production gates still open

1. Define the upstream application, request sizes, acceptable false-block rate, latency target, traffic mix and tolerated downtime. Use representative labeled traffic collected with permission. Validate out of band before allowing enforcement.
2. Terminate TLS at a managed edge and isolate the operator plane behind identity-based access controls. Store secrets in a managed vault. Replace the development DB role with a least-privilege runtime role and a separate migrator.
3. Validate backups, data expiry, rotation, failover and recovery. This stack has a single database, Redis service and host. The daily aggregate row can become a write bottleneck. Test realistic concurrency and sustained loads before scaling it.
4. Verify readiness against application-specific needs, route compatibility, upstream timeouts and buffered responses. This implementation is for bounded HTTP requests. It has no WebSocket or streaming guarantee.
5. Pin and scan release artifacts, review the dependency inventory, connect alerts to on-call responders and exercise a canary rollback. Treat the included performance numbers as local evidence only.

### Recovery across clean CI runners

The snapshot job creates a fresh PostgreSQL instance with no network, creates the application schema from SQLAlchemy metadata and inserts 128 generated records. It transfers only this temporary custom-format dump and two checksums through job outputs. It cannot select an existing database or volume. After source teardown, a new runner checks the archive checksum before restore, compares all nine populated tables and their sequences, then requires a successful write with ID 129. A third runner restores the new snapshot, verifies write 129 survived and commits write 130. On both restores, the drill compares each day’s dashboard totals and verdict counts with the request journal. Each new write updates the journal and dashboard counters in one transaction, then repeats the comparison. The separate replica drill verifies the rolled-back policy, verdict, resolved case and label while each proxy is offline. No backup is published.

Use `ML_ENABLED=false python -m scripts.check_handoff local` to rehearse all three database stages on one Docker host. The runner test exercises transfer and recovery after source loss. It does not test a production backup repository, regional failover, production data volumes or the recovery time of a customer deployment. A checksum is an integrity check inside the trusted CI run. The restore input must come from the synthetic producer.

## JSON length reviews in shadow mode

Owners can add `"shadow_string_lengths":{"title":[1,120]}` to an exact route alongside
`"json":{"fields":{"title":["string"]},"required":[]}`, `limits` and `numeric`.
Use public fields with documented expectations. Avoid secrets, authentication material
and personal data. The inclusive bounds count Unicode code points after JSON decoding.
A policy accepts 1–32 declared string fields with bounds between 0 and 65,536.

In shadow mode, a forwardable request outside any configured range increments
`nightwatch_shadow_string_lengths_total` once and sets the optional decision event's
`string_length_review` flag. No field names, lengths or values are included in the
event. Missing and non-string values remain subject to the normal JSON schema checks.
There is no effect on scoring, forwarding or enforcement. A review may coincide with a
burst, so use event IDs to count unique requests. No bounds are learned automatically.

## Shared burst detection

The one-second `shadow_burst_limit` window is local by default. For replicas with
the same named `POLICY_APP`, policy database, `API_SECRET_KEY` and private `REDIS_URL`,
set `WAF_MODE=shadow` and `SHADOW_BURST_SHARED=1` on every worker. Use a separate
application name for each tenant. Restart all workers with the flag set to 0 to
return to local windows. The 60-second repeat counter is always local.

Redis uses its own clock and an atomic script. The application derives a scoped key
and sends keyed request digests and numeric limits. The counter stores at most 1,024
active inputs per application, with at most 300 timestamps per input. A revision
change starts separate histories. Inactive entries expire after one second. Popular
identical requests from different visitors can still combine. Restrict Redis access,
verify script permissions and measure the additional round trip on the target network.

Monitor `nightwatch_shadow_burst_skips_total` by reason. At capacity, existing windows
continue updating while new inputs are skipped. A Redis error in this optional counter
skips the observation. Neither case changes verdicts. Independent mandatory checks,
including shared rate limits, still follow their usual outage policy.

Run `python -m scripts.check_shared_bursts` with Docker. Eight clients submitted 200
identical synthetic observations within one second at a limit of three and received
197 flags. The disposable fixture checks scope, privacy, admission and expiry. This
exercises a real Redis instance on one host. It does not measure a production cluster.

## Conditional API fields and source bursts

An owner can require a field when another required field selects a documented
enum value. This example requires an address for shipping. It checks presence
and type. Address validity and account permissions remain application responsibilities.

```json
{"POST /order":{"limits":{},"numeric":[],"shadow_source_limit":3,
 "json":{"fields":{"delivery":["string"],"address":["string"]},
 "required":["delivery"],"enum":{"delivery":["ship","collect"]},
 "required_when":{"address":{"delivery":"ship"}}}}}
```

A missing dependent field produces PROFILE_JSON_CONDITION. Start in monitor
mode. Known-routes and block modes enforce this owner-supplied contract.
Use at most 32 conditions, one selector per dependent field.

For exact routes, shadow_source_limit (3–300) counts forwardable requests from
one proxy-visible source to the same method and path within one second, across
different bodies and queries. It uses the local or shared burst backend with a
separate keyed fingerprint. It sets the source_burst event flag and increments
nightwatch_shadow_source_bursts_total without changing decisions. The flag
does not export addresses. Verify proxy trust first. Shared IPs can combine
unrelated users and counters share the burst capacity. Deduplicate overlapping
signals by event ID. The public crAPI replay lacks client identity, so coverage
for this option is based on synthetic tests only.

### Sustained shared counter test

Run `python -m scripts.check_shared_bursts --seconds 60` with Docker. Options
are 5, 60 and 300 seconds. After the isolation and expiry checks, eight clients
issue 25 observations each per second, alternating between two shared inputs.
A fresh revision per second isolates each expected count. The check requires
exactly three unflagged and 97 flagged per input per second, without skips.
It fails if an input batch spans a second or the run finishes too early.

[Local result](shared-burst-load.json) across 12,000 observations gave 11,640
expected reviews and 360 expected unflagged decisions. The p95 and p99 times
were 3.066 and 3.568 ms per counter call. This measures Redis on loopback,
excluding HTTP, storage and upstream processing.

## Upstream authorization context

Set `UPSTREAM_AUTH_CONTEXT=1` only for a trusted origin that independently
authenticates each request and sets both response headers. It must overwrite
any client-derived values. Use an authenticated, protected upstream connection.

* X-Nightwatch-Identity accepts anonymous, authenticated or service.
* X-Nightwatch-Authorization accepts allow or deny.

NIGHTWATCH strips both reserved headers in both directions even when the feature
is off. Only origin response headers feed the optional
`nightwatch_upstream_authorization_total` counter. Missing, duplicate, incomplete
or unrecognized context is counted separately. Review deny decisions paired with
HTTP 2xx under the denied_success outcome. An application can legitimately use a
success envelope for a denial, so confirm the actual application result. This is
post-response telemetry. It neither grants access nor prevents actions. No
user IDs, tokens or request data become metric labels.

## Hourly shadow baselines

Run `python -m benchmark.hourly store ../routes.json ../peaks.jsonl` privately.
Supply one independently reviewed aggregate per exact route and UTC hour per day.
Peak counts identical forwardable inputs in a rolling one-second interval across
the same worker topology used in deployment. Each JSONL line looks like this.

```json
{"application":"store","route":"GET /shop","day":"2026-01-01","hour":12,"peak":5,"label":"benign"}
```

The draft uses the latest 28 observed days per hour, requiring at least seven.
It proposes the lower median plus three lower median absolute deviations, with
a minimum of three. Suggestions above 300 are withheld. Mixed applications,
unreviewed labels, duplicate hours and routes without an exact shadow_burst_limit
are rejected. Compare on a separate later period including promotions and quiet
days. Rerun as patterns change. No policy is published by this command.

After review, copy a route's desired hours into its policy, for example
`"shadow_hourly_limits":{"12":5}` alongside `"shadow_burst_limit":3`.
Omitted hours use the fallback. Remove obsolete overrides explicitly. A limit
change starts a separate one-second history and can undercount near the boundary.
Keep UTC clocks aligned. This affects shadow alerts only. A source-address
threshold is independent. No incoming traffic automatically changes a baseline.

## Reading decision details

Quick Test shows the active block and monitor thresholds, verdict with and
without model scoring, independently blocking rules and other matches. A rule
can be sufficient for blocking even when another rule also matched. A WordPress
template or sensitive-path finding includes its first normalized match category.
The inspection result excludes matched text. Use synthetic input only.

Expand **Decision details** under a retained investigation to see the recorded
risk, rule or heuristic score, stored model score and current guidance for known
rule IDs. Historical zero model scores cannot distinguish missing predictions
from a genuine zero. These details use the stored case without reconstructing
the original request or assuming current policies applied at that time.

### Five-minute replica endurance check

On a fresh disposable Compose staging stack with no other traffic, use the
[sustained HTTPS procedure](#sustained-https-check) with
`python -m benchmark.sustained --endurance`. Run it from the repository root
with the same Compose project selected. Keep the built-in echo backend, both
replicas, the 4,000 per minute test quota and certificate verification. Do not
run it against a customer deployment.

This schedules 15,000 mixed requests at 50 per second over five minutes with
up to 12 in flight. Each call checks the HTTPS status, verdict and response
payload. The test takes process-summed request counters directly from both
replicas before and after the run and checks the shared daily SQL counter.
It fails on any missed slot or unexpected response, a replica with no traffic
or a count mismatch. Late slots are skipped rather than queued. Latency is
client-observed time for completed calls and includes the local HTTPS handshake.
This measures one local traffic mix and does not set production capacity.

[Five-minute local result](replica-endurance.json) on the rules-only fixture
completed all 15,000 scheduled calls, with 7,500 per replica and 15,000 matching
SQL decisions. No requests failed or missed their slots. Median latency was
6.81 ms, p95 was 8.16 ms and p99 was 9.05 ms. These include upstream time.
They do not measure added latency relative to a direct connection.

### WordPress inline formatting

For a reviewed WordPress origin, enable both `WORDPRESS_BLOCKS=1` and
`WORDPRESS_INLINE=1` to recognize standard paragraph blocks with up to
16 unnested strong or em pairs per paragraph. Both options default off.
Only literal structural block comments are excluded from the SQL comment
check. Inline text, attributes, other fields and independent rules retain
inspection. Unsupported markup falls back to the normal rule.

[Isolated editor rehearsal](wordpress-inline.json) verified three previously
blocked formatted drafts by reading back their exact contents. All 87 benign
actions avoided a block, with the malformed control still detected.
Run `python scripts/check_wordpress.py --shop`. This is a synthetic editor
improvement. It does not resolve the public WordPress path false positives.

### Repeated application denials

Enable `UPSTREAM_AUTH_CONTEXT=1` and set `UPSTREAM_DENIAL_LIMIT=3` (default
0 disables correlation, valid enabled range 3–300). A trusted backend must
generate the identity and decision headers and a stable, application-scoped
random pseudonym in `X-Nightwatch-Subject` (32 lowercase hexadecimal digits).
Never send credentials, account IDs or IPs. All three headers are stripped
in both directions. Use an authenticated upstream connection.

For authenticated or service denials, the fourth and later denials across
routes in a rolling minute increment `nightwatch_denial_correlation_total`
with outcome `repeated`. Other outcomes are `within_limit`, `unattributed`
(including anonymous), `capacity` and `redis`. This measures responses,
not unique users, and never changes enforcement. Successful HTTP responses
reporting a denial also count. Only keyed digests are retained as keys.
Histories separate identity class, policy revision and threshold. Local
windows cover one worker and evict least recently used keys at 1,024.
Set `SHADOW_BURST_SHARED=1`, `REDIS_URL` and `POLICY_APP` for atomic
cross-worker tracking. Shared capacity exhaustion or Redis errors leave gaps.

### Per-application calibration

Run `python -m benchmark.app_calibration DATA_DIR ensemble.json` with the
public benchmark inputs, PyArrow and scikit-learn. The
[aggregate report](app-calibration.json) compares a frozen portable model
with a separate increasing sigmoid per application. Only rule misses enter
review scoring. Development and test samples are capped at 3,000 and 2,000
distinct requests per class respectively. Training excludes conflicting
development vectors and all selected test vectors. Require at least 30 of
each class on both sides. The base bundle has its own training history.
These public splits do not establish future application performance.

Lower Brier loss and ten-bin expected calibration error (ECE) are better.
Both must improve alongside the paired review checks, including a 1% upper
Wilson bound on benign reviews and zero lost malicious reviews. WordPress
improved Brier from 0.58790 to 0.22360 but lost all 942 malicious review
signals along with 1,864 benign ones. crAPI had only 15 distinct eligible
benign training vectors. VAmPI and WAF-v2 worsened both probability metrics.
All four candidates remain on hold. Reviews are advisory, separate from
blocks. The command changes no deployed model or threshold.

### Live behavior

The authenticated Overview samples counters every ten seconds. Select
**Since last sample** for changes between consecutive observations. A dash
means there is no comparable baseline yet, including after a counter reset
or instance change. Off means the associated feature is disabled. Burst
and length signals also need an applicable shadow policy. Counts cover
one worker or one multiprocess replica, identified by an opaque tag.
Use Prometheus for fleet totals. One denial can contribute to several
signals. Gaps include unattributed denials and skipped shared observations.
The panel clears on sign-out and contains no subject IDs.

### Extended replica endurance

Use a fresh disposable rules-only stack with the built-in demo target and
no other traffic. Follow the [sustained HTTPS procedure](#sustained-https-check)
with `RATE_LIMIT_REQUESTS=6000` for both replicas and run
`python -m benchmark.sustained --extended`. The manual
[replica endurance workflow](../.github/workflows/replica-endurance.yml)
runs the same loopback test on an isolated runner. Runner contention can
cause missed slots. Any miss fails the check.

The schedule rises from 50 to 75 requests per second and from five to six
minutes. The client permits 16 outstanding requests and opens a fresh
verified HTTPS connection per call. The 27,000 slots are split across six
one-minute windows. Check the overall counts, individual windows and
per-replica totals together. This is a synthetic demo workload. Results
include client and backend time and cannot establish WordPress capacity.

Both [six-minute local runs](replica-extended.json) **failed the no-skip
requirement**. In the initial run 26,994 requests completed and six slots
were missed. After splitting the client wait and adding diagnostics, 26,996
completed, with four late starts and zero busy-worker misses. Each replica
served 13,498 on the rerun. PostgreSQL matched all completed requests on
both runs, with zero response errors. Rerun p95 was 7.35 ms and p99 was
8.56 ms for completed calls. The two runs alone cannot establish whether
the pacing change helped. A separate preflight timed out reading the Docker
counter before measurement. Recheck on a dedicated load generator before
claiming sustained 75/s.

### Deployment health score

Run `python -m benchmark.health` to regenerate the
[public report](deployment-health.json). The test suite compares it with
the committed report. The score is the percentage of checks passed. Missing
checks remain in the denominator. A failed check has adverse or invalid
evidence. Missing means an omitted field or a detection rate with no
observations. Each group lists the checks to address.

| Group | Checks | Evidence |
| --- | ---: | --- |
| Detection | 5 | Wilson bounds, later labels, critical journeys and false blocks |
| Operations | 6 | Ownership, alerts, retention, release scan, review time and added latency |
| Recovery | 4 | Rollback, multi-host failover, restore time and data loss |
| Signed release only | 8 | Qualification, inventory, identities, freshness, scope and rollback receipt |

The public report has two measured checks out of 15 per application.
WordPress meets the 50% lower recall bound and misses the 1% upper
false-block bound. crAPI misses both bounds. Zero false blocks in 180
benign examples still gives a 2.09% upper bound. The other 13 checks need
deployment evidence. Neither public score describes service uptime or the
probability of a safe deployment. The isolated HTTPS schedule failures
appear separately and cannot supply application evidence.

For a specific deployment, follow the [signed qualification procedure](product-status.md#deployment-qualification-from-paired-observations).
The existing `python -m benchmark.release_check` command includes all 23
checks under `health` after verifying signatures. Invalid signatures or
unreadable inputs abort evaluation. Any hold still gives exit 1. A perfect
score advances only to operator review. This offline assessment neither
changes policy nor replaces the live `/readyz` dependency check.

### Behavioral priority

For each forwardable decision, NIGHTWATCH combines only signals from that
request and its response. With security events enabled, the decision is
written at response finalization so upstream denials can be included.
Enforcement blocks are still exported immediately. The new `behavior`
object contains a score, a band and the contribution of each selected
signal. No identifiers are added. A failed or missing upstream observation
does not imply authorization. Check telemetry gaps separately.

| Signal family | Points, highest applicable value per row |
| --- | --- |
| Authorization | Denial reported with 2xx 60, repeated denial 45, ordinary denial 10 |
| Traffic | Source burst 30, route burst 20, repeated request 15 |
| Payload | Reviewed length exception 15 |
| Model | Advisory model review 10 |

Sum the rows, capped at 100. Quiet is zero, low is 1–29, review is 30–59
and urgent starts at 60. For example, a repeated denial plus a source
burst scores 75 even if a route burst also fired. These initial weights
are triage heuristics. They do not represent probabilities or change the
verdict. `nightwatch_behavior_total` counts each eligible decision once by
band. The dashboard shows review and urgent counts. Signals depend on the
configured shadow, model and authorization settings.

### Load generator scheduling and memory

The paced driver now retains only outstanding futures and stores compact
numeric results by scheduled slot. Per-minute accounting uses the original
slot even if a response completes in another window. The report includes
`dispatch_lag_ms` for every scheduled slot including misses, measured before
submission. This measures the generator's scheduling delay, separate from
response latency. It does not measure the actual socket start time.

In a 27,000-slot virtual-clock comparison with immediately completed Python
futures, peak traced Python allocations fell from 51,630,128 to 7,621,821
bytes. The [loopback rerun](replica-paced.json) completed 26,991 requests
at 74.97/s with zero errors and matching replica and SQL counts. Nine late
starts failed the original no-skip gate. No workers were exhausted. The
maximum delay was 54.252 ms against a 13.33 ms slot. The memory savings
did not resolve scheduling reliability on this host.

The [isolated GitHub run](https://github.com/CRAzyAbd/nightwatch/actions/runs/52947191644)
at commit `4dd97dd` passed the same gate. The [aggregate results](replica-runner.json)
show 4,500 calls in each of six minutes, zero skips, zero response errors,
13,500 requests per replica and 27,000 decisions recorded. End-to-end p95
was 12.10 ms and p99 was 15.65 ms. The maximum dispatch delay was 3.03 ms.
This verifies the schedule on one runner with the rules-only echo fixture.
Differences in hosts prevent attributing the result to the code alone.
The run cannot establish a customer-facing latency or throughput guarantee.

### Deployment reports and incident history

In Overview, expand **Deployment health** and choose a JSON report saved
from `python -m benchmark.release_check`. The local preview checks the
four group totals and reconciles the holds. It displays passed, failed
and missing checks without uploading the file. Clear removes the preview,
as does sign-out. The 64 KiB limit applies to the report. Select the
generated result only. Keep signing keys and the evidence files private.
The preview cannot authenticate a report or establish its freshness.
Use the signed CLI procedure for the current candidate.

Grafana's **NIGHTWATCH · Traffic and health** dashboard includes six
additional panels below the original twelve. The deployment stat expects
two scrape targets, with separate history per replica. A successful
scrape only shows that metrics are reachable. Verify dependency readiness
separately. The behavior and denial charts show per-minute rates averaged
over five minutes across replicas, with a separate observation gap chart.
The incident timeline shows firing NIGHTWATCH alerts over the selected
time range. A blank period can indicate missing observations. Check
scrape history before declaring recovery. History is limited by the
retention and lifetime of the staging Prometheus instance.

The initial `NightwatchUrgentBehavior` warning requires an estimated ten
urgent responses in five minutes sustained for one minute. Calibrate
this threshold against the pilot's operator workload. The alert has no
enforcement effect. Local staging delivery remains disabled by default.

### Access after denials

Enable `UPSTREAM_ACCESS_SEQUENCE=1` alongside the trusted
[denial context](#repeated-application-denials). It defaults off. After at
least `UPSTREAM_DENIAL_LIMIT` reported denials within 60 seconds, a reported
allow with HTTP 2xx for the same pseudonymous subject, identity class,
application and policy revision raises one `allowed_after_denials` signal.
It contributes 60 priority points. It never changes a response.

Each confirmed successful access consumes the preceding sequence, including
shorter sequences. The independent rolling denial count is unchanged.
Ordering follows responses as observed, even when requests overlap. Local
history covers one worker. Shared mode uses atomic Redis consumption across
replicas. Both use a separate bounded window. The dashboard and
`nightwatch_access_sequence_total` expose aggregate observations. Missing
subjects and storage gaps can hide transitions. Gap counts can include
both failed observations for a single response. Legitimate retries and
permission changes can trigger reviews. Confirm with application audit logs.

### Rolling application baselines

Run `python -m benchmark.adaptive` for a [synthetic comparison](adaptive.json).
For private review, pass `--application store --profile ../routes.json
--history ../peaks.jsonl --as-of 2026-02-12` using the hourly schema above.
Use independently labeled whole windows, including malicious windows.
The cutoff is the first unobserved UTC day. Keep output private as it
contains the reviewed routes and proposed hourly overrides.

Each scored peak uses only earlier benign days for that route and UTC hour
within the preceding 28 calendar days. Require seven observations, at least
one within seven days. The median and deviation calculation is the same as
the hourly draft. Changes are capped at one quarter of the fixed threshold
rounded down, with a minimum step of one. Missing support uses the fixed
policy and is excluded from the paired counts. A suggested value needs
seven benign and two malicious evaluations at that value. Any added benign
alert, lost malicious alert or lack of improvement holds the hour.
Suggestions require review and cannot change running policy.

The illustrative 42-day fixture has two deliberately different traffic
patterns. After 14 fallback windows, the fixed threshold flagged 30 of 60
benign windows and 5 of 10 malicious windows. The rolling baseline flagged
zero benign and all ten malicious windows. These are constructed hourly
peaks, not application detection rates.

### Cross-route incident investigation

In **Investigate**, select **Cross-route incidents** to correlate at least
three untouched cases spanning two or more method and path pairs on the
current page. They must share a valid source address, application, policy
revision, shadow status and exact rule set. The five-minute window is
anchored to the newest event. Missing sources and truncated paths are
excluded. A shared address can represent many people. Treat this group as
a lead for review.

Expand a possible incident to see its timeline and case controls. Each
case keeps its own assignment, label and audit history. Claiming or labeling
a case removes it from correlation at the next refresh. Select the toggle
again to return to individual cases. Group repeats restores the original
route-specific folding. `GET /api/reviews?group=incidents` uses the existing
operator permissions and page filters. Its groups return case IDs, times
and route counts without source addresses or a persistent identity.

### Two-stage replica load test

On a disposable loopback stack using the demo backend only, choose the
**scale** input in the replica endurance workflow or follow the sustained
HTTPS procedure with `RATE_LIMIT_REQUESTS=12000` for both replicas and
`python -m benchmark.sustained --scale`. Do not raise the production quota.
The fixed targets are 18,000 calls over three minutes at 100/s, then 27,000
over three minutes at 150/s. The client permits at most 20 and 30 concurrent
calls respectively. Each stage has independent replica and SQL baselines.
A response failure or count mismatch stops the run. A client scheduling
miss allows the second measurement only when all sent calls reconciled.
Any miss still fails the overall test. Latencies cover completed calls.

The [isolated GitHub workflow](https://github.com/CRAzyAbd/nightwatch/actions/runs/52958467065)
at commit `00038dc` passed both stages. The [aggregate results](replica-scale.json)
include the per-minute measurements and schedule delays.

| Requests per second | Completed | Per replica | PostgreSQL | Errors | Skips | p95 | p99 |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 100 | 18,000 | 9,000 | 18,000 | 0 | 0 | 9.51 ms | 12.89 ms |
| 150 | 27,000 | 13,500 | 27,000 | 0 | 0 | 9.73 ms | 13.80 ms |

The client opened fresh verified HTTPS connections. These are end-to-end
latencies on one runner with the bundled rules-only echo fixture. This run
does not establish sustained multi-hour capacity, WooCommerce throughput,
ML-enabled performance or added latency relative to a direct connection.

### Cross-session audit review

Run `python -m benchmark.session_sequences APP events.jsonl` locally on
trusted application audit exports. Supply application, revision, subject,
session, second and decision. Use 32 lowercase hex pseudonyms for the subject
and session, integer UTC seconds in observation order and allow or deny for
the decision. Never supply actual session tokens. A success after three
denials in the preceding minute raises a review count when the successful
session differs from each denying session. A success consumes the history.
Output contains aggregate counts only, including capacity evictions. A
session change can be legitimate. This offline review complements the live
response-level signal.

Run `python -m benchmark.adaptive_scenarios` to repeat the paired backtest
on stable, weekend-heavy, growing, promotional and sparse synthetic
workloads. The [results](adaptive-scenarios.json) include false alerts,
lost positive windows, fallbacks and proposed overrides for each scenario.
The generator uses a fixed seed for paired comparisons.

### Rule-based escalation

Set `AUTO_ESCALATE_RULES` to comma-separated NIGHTWATCH detector IDs for a
named application. Matching new block cases, including shadow would-blocks,
enter the escalated queue with a versioned system event in the same database
transaction. Administrators accept the handoff through Investigate. An empty
setting disables automatic escalation. Feedback remains an operator decision.

### Three-stage replica load test

The `high_scale` workflow input uses the disposable 20,000/minute quota
and `--high-scale`. It schedules 36,000 calls at 200/s, 45,000 at 250/s
and another 96,000 at 200/s over eight minutes. Each stage verifies its
own replica counts and PostgreSQL total. All three require zero errors
and zero missed slots for the run to pass.

The [isolated workflow](https://github.com/CRAzyAbd/nightwatch/actions/runs/52989704870)
at commit `dfe24df` completed 174,194 of 177,000 scheduled calls. Every sent
call returned the expected response and reconciled with both replica counters
and PostgreSQL. The run failed its zero-missed-slots gate in all three stages.
The [per-minute results](replica-high-scale.json) include dispatch lag and end-to-end latency.

| Target | Scheduled | Completed and recorded | Client slots late / busy | Response errors | p95 | p99 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 200/s for 3 min | 36,000 | 34,761 | 5 / 1,234 | 0 | 87.39 ms | 381.88 ms |
| 250/s for 3 min | 45,000 | 44,154 | 808 / 38 | 0 | 90.97 ms | 158.29 ms |
| 200/s for 8 min | 96,000 | 95,279 | 30 / 691 | 0 | 28.62 ms | 129.92 ms |

The client missed 843 dispatch deadlines and found every client worker busy at
1,963 other scheduled slots. The client and demo services shared a runner.
These measurements do not isolate which component limited throughput.

### Cross-session observations across proxy replicas

With a named application, Redis, shared burst telemetry and upstream access
sequences configured, set `UPSTREAM_SESSION_SEQUENCE=1` on both proxies.
The trusted application can return one `X-Nightwatch-Session` header containing
a 32-character lowercase hexadecimal pseudonym, alongside its existing
subject, identity and authorization headers. Derive the pseudonym at the
application. Keep actual session cookies and credentials out of these headers.

The proxy strips the session header in both directions. For a confirmed
successful response, Redis atomically consumes the last three denials for the
same application, revision, identity and subject. All three must fall inside
60 seconds and have known sessions different from the successful one.
The metric `nightwatch_cross_session_total{outcome="confirmed"}` counts the
transition once across replicas. Capacity and Redis errors have separate
counters. Session tags in Redis are keyed digests and expire after 60 seconds.
This advisory signal does not change the response verdict.
