# Rules-only pilot validation

The [aggregate measurements](hardening.json) cover disposable local fixtures on Docker Desktop for ARM64. All requests used synthetic actions or separately replayed public data. No live application or external identity service participated.

## Container comparison

| Rules-only build | Size | OS packages | Python distributions | High or critical findings |
| --- | ---: | ---: | ---: | ---: |
| `fffd5cd` · Debian | 393 MB | 87 | 26 | 53 |
| `b16bbed` · Alpine | 195 MB | 38 | 29 | 0 |

Trivy 0.77.0 scanned both images offline with the same database dated 24 December 2026. The old image had 214 package findings across all severities. The Alpine candidate had zero reported findings and its package versions matched the inventory. The scanner did not recognize the Alpine 3.25 support date. [Alpine's release table](https://alpinelinux.org/releases/) lists 3.25 as supported. Repeat the [release check](releases.md#inspect-dependency-findings) on the exact image and architecture being considered. A clean package scan cannot establish application security. The full ML image and the rest of the stack are outside this comparison.

The hardened build excludes training code, documentation and tests. Application files belong to root and the runtime uses UID 1000. Git archive permissions are normalized during the build. The disposable WordPress target adds its own benchmark code.

## Mixed HTTPS traffic

Two local proxies shared PostgreSQL and Redis. The client scheduled 50 requests per second for 180 seconds across four routes. Each run verified four preflight actions separately. The second run used the same database after the first. Other local work may affect scheduling.

| Query path | Completed | Missed starts | Errors | Median | p95 | p99 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Original | 8,999 | 1 | 0 | 7.65 ms | 9.71 ms | 12.49 ms |
| Reused SQL statements | 9,000 | 0 | 0 | 7.11 ms | 9.03 ms | 10.22 ms |

The baseline missed one scheduled start and failed the strict completion check. The optimized run passed. The database recorded every completed request in both runs. The measurements compare one run each and cannot establish a capacity limit or a guaranteed speedup. See the [reproduction steps](operations.md#sustained-https-check).

## WooCommerce concurrency

A first check of the hardened image at 24 clients returned p99 of 252 and 265 ms. We repeated the old and new versions back-to-back with the same pinned plugin archive. Each complete run verified 2,982 logged decisions and 84 carts over six windows. Here are the two 24-client windows in ascending and descending order. The [store workload](operations.md#higher-concurrency-on-the-store-fixture) uses a threaded SQLite proxy with WordPress in a separate container.

| Measurement | Previous rules image | Hardened rules image |
| --- | ---: | ---: |
| Requests per second | 203.24 / 199.05 | 203.61 / 199.08 |
| Median, ms | 110.47 / 110.20 | 107.61 / 108.79 |
| End-to-end p99, ms | 222.05 / 223.40 | 217.80 / 252.43 |
| Storage p99, ms | 79.64 / 84.65 | 64.00 / 66.79 |
| Upstream p99, ms | 171.35 / 162.41 | 168.41 / 198.97 |

The median and storage timings improved in both windows. Overall throughput barely changed. The second p99 rose by 29 ms while upstream p99 rose by 37 ms. These percentiles describe different sets of requests. Longer runs are needed to isolate the cause.

## Recovery and access

- During replica transitions all 139 HTTPS readiness samples succeeded. A fresh PostgreSQL instance restored 18,061 request logs and verified all eight tables, sequences and a test write. The restore ran on the same host.
- The [dependency drill](operations.md#verify-dependency-outages) observed four HTTP 503 responses to searches across two outages with no upstream deliveries. Both replicas recovered after each restart. All six successful searches matched the target log and PostgreSQL totals.
- [Single sign-on](operations.md#optional-single-sign-on) used a synthetic provider with temporary keys. A browser signed in as a reviewer and signed out. The provider integration remains disabled by default.
- [WordPress shadow testing](operations.md#compare-shadow-policies-on-wordpress) verified 152 logged decisions across two revisions. The candidate allowed all 12 valid pagination requests and flagged all five controls. These are scripted application checks. Independent application labels are still needed to assess detection performance.

## Remaining deployment checks

Rehearse recovery on a separate host, deliver and resolve an alert through an approved receiver, test the actual identity provider and measure independently labeled traffic in shadow mode before enabling enforcement.
