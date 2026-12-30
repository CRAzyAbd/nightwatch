"""Offline verdict and rule coverage checks. No payloads are sent or printed."""
import argparse
import json
from pathlib import Path
from urllib.parse import urlencode

from benchmark.wordpress_shadow import POLICY, visitors
from core import engine
from tests.test_engine import TESTS

ROOT = Path(__file__).resolve().parents[1]


def verify(result, verdict, rules, name):
    matched = {r["id"] for r in result["matched_rules"]}
    if result["verdict"] != verdict or not set(rules).issubset(matched):
        raise ValueError(f"Detection regression in {name}. Expected {verdict}, "
                         f"received {result['verdict']}. Missing rule IDs {sorted(set(rules) - matched)}")


def fixtures():
    reference = json.loads((ROOT / "tests/detection-baseline.json").read_text())
    if len(reference) != len(TESTS) or sum(r["verdict"] == "BLOCK" for r in reference) < 19:
        raise ValueError("Incomplete reference set")
    for i, (test, row) in enumerate(zip(TESTS, reference, strict=True)):
        if row["verdict"] != test["expected"] or (row["verdict"] == "BLOCK" and not row["rules"]):
            raise ValueError(f"Invalid baseline at index {i}")
        verify(engine.analyze(test["request"], route_policy=(None, "monitor")),
               row["verdict"], row["rules"], f"engine case {i}")
    count = 0
    for kind, url, data in visitors():
        req = dict(method="POST" if data else "GET", url=url)
        if data:
            req.update(body=urlencode(data), headers={"Content-Type": "application/x-www-form-urlencoded"})
        verdict = "MONITOR" if kind == "login_page" else "ALLOW"
        verify(engine.analyze(req, route_policy=(POLICY, "known_routes")), verdict,
               ["PROFILE_ROUTE"] if verdict == "MONITOR" else [], f"visitor {count}")
        count += 1
    if count != 59:
        raise ValueError("Review the visitor baseline before changing coverage")
    print(f"Verified {len(reference)} engine cases and {count} WordPress requests.")


def check_public(folder, *, assets=False):
    from benchmark.attribution import wordpress
    from benchmark.flag_replay import evaluate

    report = "wordpress-assets.json" if assets else "flag-replay.json"
    reference = json.loads((ROOT / "docs" / report).read_text())
    for split in ("development", "test"):
        row = evaluate(*wordpress(folder, split), assets=assets)
        for key in ("baseline", "candidate"):
            current, old = row[key]["confusion"], reference[split][key]["confusion"]
            if (current["tp"] < old["tp"] or current["fp"] > old["fp"] or
                    current["tp"] + current["fn"] != old["tp"] + old["fn"] or
                    current["fp"] + current["tn"] != old["fp"] + old["tn"]):
                raise ValueError(f"Public counts regressed for {split} {key}")
        if row["changed_blocks"]["removed_malicious"] or row["changed_blocks"]["added_benign"]:
            raise ValueError(f"Paired regression in {split}")
        if assets and row["changed_blocks"]["added_malicious"] < reference[split]["changed_blocks"]["added_malicious"]:
            raise ValueError(f"Lost read-only detections in {split}")
        print(f"Verified {split} public counts and paired changes for {report}.")


def check_api(folder):
    from benchmark.api_shadow import evaluate

    reference = json.loads((ROOT / "docs/api-shadow.json").read_text())
    for split in ("development", "test", "combined"):
        if evaluate(folder, split) != reference[split]:
            raise ValueError(f"Review crAPI block or shadow coverage changes in {split}")
        print(f"Verified crAPI block and shadow counts for {split}.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wordpress", type=Path, help="Also verify the pinned public WordPress capture")
    parser.add_argument("--assets", type=Path, help="Verify reviewed WordPress asset policy against the public capture")
    parser.add_argument("--crapi", type=Path, help="Verify crAPI block and advisory coverage on the pinned testbed")
    args = parser.parse_args()
    fixtures()
    if (args.wordpress or args.assets or args.crapi) and engine.ML_AVAILABLE:
        parser.error("The public reference requires ML_ENABLED=false")
    if args.wordpress:
        check_public(args.wordpress)
    if args.assets:
        check_public(args.assets, assets=True)
    if args.crapi:
        check_api(args.crapi)
