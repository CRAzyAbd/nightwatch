"""Manage independent Compose pilots from a local operator-owned manifest."""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic, sleep

import requests

from core.deployment import origin, valid_name
from scripts import setup_mfa, setup_staging, setup_tls

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = "http://target:5001"


def validate(items):
    if not isinstance(items, list) or not items:
        raise ValueError("Expected a nonempty list of applications")
    names, used = set(), set()
    for row in items:
        if not isinstance(row, dict) or set(row) != {"name", "target", "ports"}:
            raise ValueError("Expected name, target and three ports")
        name, ports, target = row["name"], row["ports"], row["target"]
        if not isinstance(name, str) or not valid_name(name) or name in names:
            raise ValueError("Application names must be unique lowercase slugs")
        names.add(name)
        if (not isinstance(target, str) or origin(target) != target
                or target != FIXTURE and not target.startswith("https://")):
            raise ValueError("Use a canonical HTTPS origin or the bundled target")
        if not isinstance(ports, list) or len(ports) != 3:
            raise ValueError("Provide traffic, operator and Grafana ports")
        for port in ports:
            if type(port) is not int or not 1024 <= port <= 65535 or port in used:
                raise ValueError("Choose distinct unprivileged loopback ports")
            used.add(port)
    return {row["name"]: row for row in items}


def init(folder, items):
    validate(items)
    if folder.resolve().is_relative_to(ROOT):
        raise ValueError("Keep state outside the checkout")
    if folder.exists():
        raise FileExistsError("Refusing to replace an existing fleet")
    with TemporaryDirectory(dir=folder.parent) as tmp:
        path = Path(tmp)
        (path / "apps.json").write_text(json.dumps(items, indent=2))
        (path / "project").write_text("nw-" + secrets.token_hex(8))
        for item in items:
            home = path / item["name"]
            home.mkdir(mode=0o700)
            setup_staging.generate(home)
            setup_mfa.main(home)
            tls = home / ".tls"
            tls.mkdir(mode=0o700)
            setup_tls.issue(tls)
        path.rename(folder)


def inventory(folder):
    folder = folder.resolve()
    if folder.stat().st_mode & 0o077 or folder.is_relative_to(ROOT):
        raise ValueError("Use a private fleet directory outside the checkout")
    apps = validate(json.loads((folder / "apps.json").read_text()))
    project = (folder / "project").read_text()
    if not re.fullmatch("nw-[0-9a-f]{16}", project):
        raise ValueError("Invalid fleet or unknown application")
    return apps, project


UP = ("up", "-d", "--build", "--wait", "--wait-timeout", "180")


def compose(folder, name, *command, expected=None):
    folder = folder.resolve()
    apps, project = inventory(folder)
    if name not in apps or expected is not None and (apps, project) != expected:
        raise ValueError("Unknown application or changed fleet configuration")
    home = folder / name
    item = apps[name]
    fixture = item["target"] == FIXTURE
    traffic, operator, grafana = item["ports"]
    # Never inherit another project's credentials, policies, port settings or env files.
    env = {k: v for k, v in os.environ.items()
           if k in ("HOME", "PATH", "TMPDIR", "USER", "LANG", "XDG_RUNTIME_DIR", "DOCKER_CONFIG")}
    env.update(NW_STATE_DIR=str(home), POLICY_APP=name, TARGET_URL=item["target"],
               NW_TRAFFIC_PORT=str(traffic), NW_OPERATOR_PORT=str(operator), NW_GRAFANA_PORT=str(grafana),
               POLICY_ALLOW_BLOCKS="1" if fixture else "0", WAF_MODE="shadow" if fixture else "enforce")
    subprocess.run(["docker", "compose", "--env-file", str(home / ".env.staging"), "-p", project + "-" + name,
                    "-f", "compose.staging.yml", *command], cwd=ROOT, env=env, check=True)


def wait_ready(home, port):
    deadline = monotonic() + 60
    with requests.Session() as client:
        client.trust_env = False
        while monotonic() < deadline:
            try:
                response = client.get(f"https://127.0.0.1:{port}/readyz", timeout=5,
                                      verify=str(home / ".tls/server.crt"), allow_redirects=False)
                if response.status_code == 200 and response.json().get("status") == "ready":
                    return
            except (requests.RequestException, ValueError, AttributeError):
                pass
            sleep(1)
    raise RuntimeError(f"{home.name} failed its HTTPS readiness check")


def rollout(folder, *, deploy=False, on_start=None):
    folder = folder.resolve()
    snapshot = inventory(folder)
    apps, _ = snapshot
    for name in apps:
        home = folder / name
        for item in (home, home / ".tls", home / ".env.staging", home / ".env.mfa",
                     home / ".tls/server.key", home / ".tls/server.crt"):
            if item.is_symlink() or not item.exists():
                raise ValueError(f"Missing or linked state for {name}")
        if home.stat().st_mode & 0o077:
            raise ValueError(f"Use a private application directory for {name}")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_cert_chain(home / ".tls/server.crt", home / ".tls/server.key", password="")
        subprocess.run(["openssl", "x509", "-checkend", "180", "-noout",
                        "-in", str(home / ".tls/server.crt")], check=True, stdout=subprocess.DEVNULL)
        compose(folder, name, "config", "--quiet", expected=snapshot)
        print(f"{name} configuration checked", flush=True)
    if deploy:
        for name, app in apps.items():
            if on_start:
                on_start(name)
            compose(folder, name, *UP, expected=snapshot)
            wait_ready(folder / name, app["ports"][0])
            print(f"{name} ready", flush=True)


def summarize(apps, records):
    result = {}
    for row in records:
        name = row["application"]
        if name not in apps or name in result:
            raise ValueError("Unexpected or duplicate application report")
        counts = dict(pending=0, benign=0, malicious=0, uncertain=0)
        for group in row["groups"]:
            n = group["count"]
            if type(n) is not int or n < 0 or group["label"] not in counts:
                raise ValueError("Invalid group")
            counts[group["label"]] += n
        if sum(counts.values()) != row["engine_cases"]:
            raise ValueError("Report totals disagree")
        active = row.get("active_escalations")
        if "active_escalations" in row and (type(active) is not int or active < 0):
            raise ValueError("Invalid escalation count")
        result[name] = dict(start=row["start"], end=row["end"], cases=row["engine_cases"],
                            labels=counts, active_escalations=active)
    if set(result) != set(apps):
        raise ValueError("Expected one report for each application")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("init").add_argument("manifest", type=Path)
    commands.add_parser("summary").add_argument("reports", type=Path, nargs="+")
    commands.add_parser("check-all")
    commands.add_parser("up-all")
    for key in ("check", "up", "status", "stop"):
        commands.add_parser(key).add_argument("application")
    args = parser.parse_args()
    os.umask(0o077)
    if args.action == "init":
        init(args.folder, json.loads(args.manifest.read_text()))
    elif args.action in ("check-all", "up-all"):
        rollout(args.folder, deploy=args.action == "up-all")
    elif args.action == "summary":
        apps = validate(json.loads((args.folder / "apps.json").read_text()))
        print(json.dumps(summarize(apps, [json.loads(p.read_text()) for p in args.reports]), indent=2))
    else:
        options = {"check": ["config", "--quiet"], "up": UP,
                   "status": ["ps"], "stop": ["down"]}
        compose(args.folder, args.application, *options[args.action])


if __name__ == "__main__":
    main()
