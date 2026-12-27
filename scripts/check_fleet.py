"""Start two fresh isolated demo projects and confirm independent policy, login and case state."""
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

import pyotp
import requests
from dotenv import dotenv_values

from scripts.fleet import FIXTURE, ROOT, compose, init, rollout, summarize, validate


def demo():
    items = json.loads((ROOT / "deploy/fleet.example.json").read_text())
    if set(validate(items)) != {"editorial", "store"} or any(row["target"] != FIXTURE for row in items):
        raise ValueError("Demo requires only the two bundled backends")
    return items


def check(folder):
    expected = demo()
    if json.loads((folder / "apps.json").read_text()) != expected:
        raise ValueError("Use a new, unmodified demo pair")
    apps = validate(expected)

    def call(name, path, *, operator=True, token=None, body=None):
        port = apps[name]["ports"][int(operator)]
        with requests.Session() as session:
            session.trust_env = False
            return session.request("GET" if body is None else "POST", f"https://127.0.0.1:{port}{path}",
                                   verify=str(folder / name / ".tls/server.crt"), timeout=5, json=body,
                                   headers={"Authorization": "Bearer " + token} if token else {},
                                   allow_redirects=False)

    auth, reports = {}, []
    try:
        for name in apps:
            password = dotenv_values(folder / name / ".env.staging")["ADMIN_PASSWORD"]
            seed = dotenv_values(folder / name / ".env.mfa")["ADMIN_TOTP_SECRET"]
            credentials = dict(username="admin", password=password, otp=pyotp.TOTP(seed).now())
            auth[name] = call(name, "/auth/login", body=credentials).json()["token"]
            policy = call(name, "/api/policies", token=auth[name]).json()
            if policy["application"] != name or policy["version"] != 0:
                raise RuntimeError("Unexpected initial policy")
        for name, other in (("editorial", "store"), ("store", "editorial")):
            if call(name, "/api/policies", token=auth[other]).status_code != 401:
                raise RuntimeError("Unexpected cross-project authentication")
        policy = {"GET /search": {"limits": {}, "numeric": []}}
        update = dict(base=0, mode="known_routes", document=json.dumps(policy))
        if call("editorial", "/api/policies", token=auth["editorial"], body=update).status_code != 201:
            raise RuntimeError("Fixture publish failed")
        for name, verdict in (("editorial", "MONITOR"), ("store", "ALLOW")):
            response = call(name, "/search?q=books", operator=False)
            if response.status_code != 200 or response.headers.get("X-Nightwatch-Verdict") != verdict:
                raise RuntimeError("Unexpected application policy result")
            if name == "editorial":
                case = call(name, "/api/reviews", token=auth[name]).json()["items"][0]
                for base, action in enumerate(("claim", "escalate")):
                    path = f"/api/reviews/{case['id']}/workflow"
                    event = call(name, path, token=auth[name], body={"base": base, "action": action})
                    if event.status_code != 201:
                        raise RuntimeError("Fixture handoff failed")
            reports.append(call(name, "/api/reviews/report", token=auth[name]).json())
        data = summarize(apps, reports)
        if data["editorial"]["active_escalations"] != 1 or data["store"]["active_escalations"] != 0:
            raise RuntimeError("Unexpected cross-project escalation")
        if data["editorial"]["labels"]["pending"] != 1 or data["store"]["cases"] != 0:
            raise RuntimeError("Application report mismatch")
        if call("store", "/api/policies", token=auth["store"]).json()["version"] != 0:
            raise RuntimeError("Unexpected policy change in second application")
        print("Verified two MFA logins, separate sessions, independent revisions, decisions and incident reports.")
    finally:
        for name, token in auth.items():
            call(name, "/auth/logout", token=token, body={})


def main():
    os.umask(0o077)
    with TemporaryDirectory() as tmp:
        folder = Path(tmp) / "demo"
        items = demo()
        init(folder, items)
        started = []
        try:
            rollout(folder, deploy=True, on_start=started.append)
            check(folder)
        finally:
            for name in reversed(started):
                compose(folder, name, "down", "--volumes", "--rmi", "local")


if __name__ == "__main__":
    main()
