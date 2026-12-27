# Manage independent application pilots

Each application has its own Docker Compose project, loopback HTTPS listeners, signing keys, operator credentials, MFA seeds, certificate, policy history, PostgreSQL volume, Redis instance and monitoring services. The command uses trusted local files. It never selects an application from incoming HTTP headers.

## Start two local examples

Use a local Docker engine, Docker Compose, Python 3.12 and OpenSSL 3. The [example manifest](../deploy/fleet.example.json) uses the bundled echo server twice. Its port arrays are ordered traffic, operator, Grafana. Start from a trusted checkout with those six loopback ports free.

```bash
python3 -m scripts.fleet ../private-pilots init deploy/fleet.example.json
python3 -m scripts.fleet ../private-pilots check-all
python3 -m scripts.fleet ../private-pilots up-all
python3 -m scripts.fleet ../private-pilots status editorial
```

`check-all` verifies the manifest, local state, certificate and key pairs, expiry and Compose configuration before any start. `up-all` repeats these checks, then starts projects in manifest order. Each traffic listener must return ready over loopback HTTPS using its own certificate before the next project starts. A failure stops the sequence. Inspect the affected project with `status NAME`. Earlier and partially started projects stay in place for inspection. Repair and rerun, or use `check NAME` and `up NAME` for one project. Keep the fleet files unchanged during rollout. Readiness does not verify the upstream application.

The private directory must be new and outside the checkout. Keep it private and back it up securely. Preserve the generated project identifier. A copy pointed at the same Docker engine addresses the same projects. Keep the application names and upstream identities stable. Never reuse an application directory for another customer's traffic.

| Example | Traffic | Operator UI | Grafana |
|---|---:|---:|---:|
| editorial | 28080 | 28081 | 28082 |
| store | 29080 | 29081 | 29082 |

Open the selected operator port at `https://127.0.0.1:28081/ui` or `https://127.0.0.1:29081/ui`. The matching application's private subdirectory holds `.env.staging`, `.env.mfa` and `.tls/server.crt`. Enroll separately, trust the matching certificate only in a test client and use separate browser profiles because cookies on the same host can span ports. The example certificates last 30 days. Plan rotation separately. The single-project pilot watcher does not manage these directories.

The demo targets use shadow mode and permit temporary policy changes. A custom manifest accepts canonical HTTPS origins with no path or credentials. Those projects start in enforcement mode with policy blocking changes disabled. Review connectivity, secrets, database backup, upstream authorization and listener configuration before using any additional target. Each project still shares the host and Docker administrator. These boundaries do not provide tenant isolation against a compromised host.

## Report and stop

Download each administrator's 24-hour incident report on the same reporting cycle. Keep reports private. The summary requires exactly one export per configured application, reconciles label totals and preserves each window separately. Each application also reports `active_escalations`, the count of retained cases awaiting administrator acceptance at export time. Older cases can still need attention, so this count can exceed the 24-hour case total. A summary of an older export shows `null` when that measure is unavailable. The summary does not collect credentials or call the operators' APIs.

```bash
python3 -m scripts.fleet ../private-pilots summary ../editorial.json ../store.json
python3 -m scripts.fleet ../private-pilots stop editorial
python3 -m scripts.fleet ../private-pilots stop store
```

Stopping removes that project's containers and network and preserves its database volume. Back up before changing or deleting state. No command here publishes a public listener.

## Automated isolation drill

Run `python3 -m scripts.check_fleet` with the project dependencies. The test creates its own fresh pair, signs in with MFA, verifies that sessions do not cross projects, changes one synthetic policy and compares decisions and reports. The same book search should produce one would-block case for editorial and none for store. The drill escalates that case and verifies that the store report still shows zero active handoffs. Both projects and their test volumes are removed at the end.
