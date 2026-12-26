"""Scan an unpublished Docker candidate against a preloaded local Trivy database."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess as sp
from tempfile import TemporaryDirectory

if __package__:
    from .release_signature import load_inventory
else:
    from release_signature import load_inventory


def check_db(metadata, now):
    updated = datetime.fromisoformat(metadata["UpdatedAt"].replace("Z", "+00:00"))
    expires = datetime.fromisoformat(metadata["NextUpdate"].replace("Z", "+00:00"))
    if not updated <= now < expires:
        raise ValueError("Refresh the local Trivy database before scanning")


def normalize(package):
    return re.sub(r"[-_.]+", "-", package.lower())


def os_version(row):
    epoch = str(row["Epoch"]) + ":" if row.get("Epoch") else ""
    suffix = "-" + row["Release"] if row.get("Release") else ""
    return epoch + row["Version"] + suffix


def summarize(inventory, report):
    if report["Metadata"]["ImageID"] != inventory["image"]:
        raise ValueError("Scan covered a different image")
    distribution = inventory.get("distribution", "debian")
    if distribution not in ("debian", "alpine", "wolfi"):
        raise ValueError("Unknown release distribution")
    if report["Metadata"].get("OS", {}).get("Family") != distribution:
        raise ValueError("Unexpected OS in scan")
    groups = {}
    for result in report["Results"]:
        kind = result["Type"]
        if kind not in (distribution, "python-pkg"):
            continue
        if kind in groups or not result.get("Packages"):
            raise ValueError("Unexpected or incomplete package scan")
        if kind == distribution:
            scanned = {(p["Name"], os_version(p)) for p in result["Packages"]}
            expected = {(k.split(":")[0], v) for k, v in inventory["system"].items()}
        else:
            scanned = {(normalize(p["Name"]), p["Version"]) for p in result["Packages"]}
            expected = {(normalize(p["name"]), p["version"]) for p in inventory["python"]}
        if not expected or not expected <= scanned:
            raise ValueError("Missing packages or version mismatch in scan")
        items = result.get("Vulnerabilities", [])
        counts = Counter(v["Severity"] for v in items)
        groups[kind] = dict(packages=len(result["Packages"]), findings=dict(counts),
                            with_fix=sum(bool(v.get("FixedVersion")) for v in items))
    if set(groups) != {distribution, "python-pkg"}:
        raise ValueError("Both operating system and Python results are required")
    return groups


def scan(inventory, cache, dest):
    if dest.exists():
        raise FileExistsError(dest)
    tag = inventory["tag"]
    if not re.fullmatch(r"nightwatch-local:v[0-9]+\.[0-9]+\.[0-9]+-[a-f0-9]{12}", tag):
        raise ValueError("Expected a local release tag")
    metadata = json.loads((cache / "db/metadata.json").read_bytes())
    check_db(metadata, datetime.now(timezone.utc))
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / "report.json"
        sp.run(["trivy", "image", "--image-src", "docker", "--scanners", "vuln", "--offline-scan",
                "--skip-db-update", "--skip-java-db-update", "--disable-telemetry", "--skip-version-check",
                "--list-all-pkgs", "--cache-dir", str(cache.resolve()), "--no-progress",
                "--format", "json", "--output", str(path), tag], cwd=tmp, check=True)
        report = json.loads(path.read_bytes())
    groups = summarize(inventory, report)
    with dest.open("x") as stream:
        json.dump(dict(database=metadata, summary=groups, scan=report), stream, indent=2)
    return groups


def blocked(groups):
    return any(set(g["findings"]) & {"HIGH", "CRITICAL"} for g in groups.values())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("cache", type=Path)
    parser.add_argument("report", type=Path)
    parser.add_argument("--trusted-key", type=Path)
    parser.add_argument("--fail-high", action="store_true", help="Exit 2 on any high or critical finding")
    args = parser.parse_args()
    groups = scan(load_inventory(args.inventory, args.trusted_key), args.cache, args.report)
    print(json.dumps(groups, indent=2, sort_keys=True))
    if args.fail_high and blocked(groups):
        raise SystemExit(2)


if __name__ == "__main__":
    main()
