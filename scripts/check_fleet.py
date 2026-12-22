"""Start two fresh isolated demo projects and confirm independent policy, login and case state."""
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, sleep

import pyotp
import requests
from dotenv import dotenv_values

from scripts.fleet import FIXTURE, ROOT, compose, init, summarize, validate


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
            end = monotonic() + 60
            while monotonic() < end:
                try:
                    if call(name, "/readyz", operator=False).json()["status"] == "ready":
                        break
                except (requests.RequestException, KeyError, ValueError):
                    pass
                sleep(1)
            else:
                raise RuntimeError("No ready fixture")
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
            reports.append(call(name, "/api/reviews/report", token=auth[name]).json())
        data = summarize(apps, reports)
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
            for name in validate(items):
                started.append(name)
                compose(folder, name, "up", "-d", "--build", "--wait", "--wait-timeout", "180")
            check(folder)
        finally:
            for name in reversed(started):
                compose(folder, name, "down", "--volumes", "--rmi", "local")


if __name__ == "__main__":
    main()
