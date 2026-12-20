<img src="screenshots/nightwatch.svg" width="100%" alt="NIGHTWATCH · Web application firewall with 30 rules, 10 threat classes and three optional models">

<p align="center">
  <a href="#run-locally"><strong>Quick start</strong></a> &nbsp; · &nbsp;
  <a href="#follow-a-request"><strong>How it works</strong></a> &nbsp; · &nbsp;
  <a href="#inspect-the-models"><strong>Model results</strong></a> &nbsp; · &nbsp;
  <a href="#operator-api"><strong>API</strong></a> &nbsp; · &nbsp;
  <a href="#verify-a-change"><strong>Tests</strong></a>
</p>

# NIGHTWATCH

A Python reverse proxy for studying web traffic. See which rule matched a request, compare the verdict with three model predictions, and inspect the evidence in a live Flask dashboard.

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

## Run locally

Use Python 3.12 and a local test environment. The included backend is a demo. Keep it on loopback and use synthetic traffic, since logs include URLs, IP addresses and user agents.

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

Visit [the Compose dashboard](http://127.0.0.1:8080/ui). To train inside the model volume, run the following commands after the WAF is healthy.

```bash
docker compose exec waf python ml/dataset_builder.py
docker compose exec waf python ml/trainer.py
docker compose restart waf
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

## Follow a request

| Stage | What NIGHTWATCH does |
| --- | --- |
| 01 · Source | Checks the rate window, active IP blocks and optional AbuseIPDB reputation. A blocked IP stops here. |
| 02 · Rules | Inspects the URL, body and header values using [30 rules across ten categories](core/regex_rules.py). |
| 03 · Models | Extracts [30 features](core/feature_extractor.py). If models are loaded, the vote combines Random Forest (30%), XGBoost (35%) and LightGBM (35%). |
| 04 · Decision | [The engine](core/engine.py) assigns a verdict. The [proxy](api/proxy.py) forwards or rejects the request and records the decision. |

**ALLOW** below 0.30 · **MONITOR** from 0.30 to below 0.65 · **BLOCK** at 0.65 or above. Monitored traffic still reaches the backend. A block returns HTTP 403.

With a rule match and a valid prediction, the starting score is 55% rule severity and 45% model probability. Critical matches always block. Strong agreement raises the minimum score to 0.90. Missing models or failed predictions leave rule scores intact. Without a match, the engine retains its heuristic score and marks model probabilities of 0.85 or higher for review.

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

## Operator API

`GET /api/health` is public. Sign in with `POST /auth/login` using JSON fields `username` and `password`. Send `Authorization: Bearer <token>` on all other management API requests.

| Task | Endpoints |
| --- | --- |
| Score and log without forwarding | `POST /api/analyze` |
| Inspect recent activity | `GET /api/dashboard/data` · `GET /api/logs` · `GET /api/logs/attackers` |
| Review stats and rules | `GET /api/stats` · `GET /api/stats/daily` · `GET /api/rules` |
| Inspect ML | `GET /api/model-report` · `GET /api/drift` |
| Manage source IPs | `GET /api/blocklist` · `POST /api/blocklist/add` · `POST /api/blocklist/remove` |
| Check reputation and limits | `GET /api/threat/check/<ip>` · `GET /api/threat/ratelimit` |

## Verify a change

```bash
ML_ENABLED=false EXPECT_ML=0 python scripts/check.py
# After training
EXPECT_ML=1 python scripts/check.py
```

The [test runner](scripts/check.py) uses temporary databases and credentials, with external reputation checks disabled. [GitHub Actions](.github/workflows/checks.yml) runs both modes on pushes and pull requests.

**Lab limits** · SQLite retains logs and restores active blocks on restart. Runtime counters, rate windows and changes to the active blocklist are process-local, so the lab uses one worker. The [dashboard](dashboard/index.html) loads charts from cdnjs and fonts from Google Fonts.

---

Built by [Abdullah Ahsan](https://github.com/CRAzyAbd) · [Portfolio](https://crazyabd.github.io/)
