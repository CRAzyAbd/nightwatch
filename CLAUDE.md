# NIGHTWATCH project notes

NIGHTWATCH is a Flask reverse proxy with 30 detection rules, 30 numeric features, an optional three-model ensemble, a dashboard and a local staging stack. Start with [the README](README.md), [operations](docs/operations.md) and [evaluation](docs/evaluation.md).

## Working agreements

- Keep changes modular. Explain one milestone at a time, with the commands and evidence needed to review it.
- Commit each tested, lasting upgrade and push it to the active GitHub review branch as soon as it is ready. Do this throughout the work. Only push reviewed, approved changes to `main`.
- Use a virtual environment. Never commit real credentials, raw traffic, database files, model binaries or private datasets.
- Keep the SQLite lab usable without Redis or PostgreSQL. Use the isolated staging stack to check shared state.
- Run `python scripts/check.py` with ML disabled, then again after training. Use a fresh disposable stack for `python scripts/check_staging.py`.

## Roadmap and evidence

| Milestone | Implemented | Remaining work |
| --- | --- | --- |
| M5 · Model evaluation | Repaired training, training-only scaling, independent evaluation, a high-severity rule floor and optional route profiles with JSON fields and variable identifiers. High scores without a matching rule are review signals. | Gather application-specific labels and test on unseen time periods. Keep the candidate offline. |
| M6 · Measurements | [Labelled application comparisons](docs/public-apps.md), false-block intervals and engine timings, plus a local capacity test and a three-minute mixed HTTPS run. | Define an operating budget and repeat with realistic request mixes, duration and database size. |
| M7 · Defensive regressions | Normal media types, form parameters, API boundaries, service failure, privacy, session and quota regressions. | Expand reviewed fixtures for the intended backend and track regressions on each release. |
| M9 · Pilot controls | [Partial profiles](docs/public-apps.md), shadow mode, versioned application policies, [named operators](docs/operations.md#named-operators) and a [private cluster template](docs/private-pilot.md). | Validate against independently labelled application traffic and rehearse on separate hosts. |
| M8 · Operations | Automated checks, two-replica staging, shared SQL blocks and counters, a same-server restore drill, Redis windows, loopback TLS, admin and viewer roles, authenticator codes, operator audit logs, session revocation, Prometheus metrics, alerts and Grafana. | Exercise multi-host availability, clean-host recovery, named account rotation, public certificate renewal and a rollback rehearsal. Connect an alert receiver. |

## Decisions to preserve

The bundled training set has 406 synthetic rows. Perfect internal scores do not predict deployment accuracy. CSIC is also generated, and its anomalous class includes benign irregularities. The historical NASA trace has no attack labels. Report review volume separately from blocks and avoid quoting either corpus as a live detection guarantee.

The staging stack uses rules only. Promoting a model requires a comparable labeled holdout, an acceptable false-positive rate and an operator review budget. No current candidate has cleared these gates.
