"""Count exclusive and overlapping block reasons without retaining request values."""
import argparse
from collections import Counter
import json
from pathlib import Path

from benchmark.field_validation import records
from benchmark.public_apps import request, sr_rows
from core import engine, profile


class Attribution:
    def __init__(self):
        self.totals = Counter()
        self.groups = {}

    def add(self, result, label, count=1, conflict=False):
        self.totals[label] += count
        if result["verdict"] != "BLOCK":
            return
        self.totals[label + "_blocks"] += count
        ids = sorted({rule["id"] for rule in result["matched_rules"]
                      if engine.SEVERITY_SCORE[rule["severity"]] >= engine.BLOCK_THRESHOLD})
        key = tuple(ids) or ("UNATTRIBUTED",)
        row = self.groups.setdefault(key, Counter())
        row[label] += count
        if conflict:
            row[label + "_conflicting"] += count

    def report(self):
        rows = sorted(self.groups.items(), key=lambda item: (-item[1]["benign"], item[0]))
        return {"totals": dict(self.totals),
                "groups": [{"rules": list(key), **dict(row)} for key, row in rows]}


def wordpress(folder, split):
    fit, scored = Counter(), Counter()
    for _, stage, label, key in sr_rows(folder / "srbh.csv", split):
        if stage == "fit":
            fit[key] += 1
        elif stage == "score":
            scored[label, key] += 1
    routes = profile.learn((request(key) for key in fit.elements()), structured=True, required_forms=True)
    return routes, scored


def attribute(routes, scored):
    report = Attribution()
    for (label, key), count in scored.items():
        other = "malicious" if label == "benign" else "benign"
        result = engine.analyze(request(key), route_policy=(routes, "known_routes"))
        report.add(result, label, count, (other, key) in scored)
    return report.report()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--wordpress", type=Path, help="Directory containing the pinned SR-BH CSV")
    src.add_argument("--labelled", type=Path, help="Private labelled JSONL")
    parser.add_argument("--profile", type=Path)
    args = parser.parse_args()
    engine.ML_AVAILABLE = engine.DRIFT_AVAILABLE = False
    if args.wordpress:
        if args.profile:
            parser.error("The WordPress benchmark fits its own profile")
        output = {s: attribute(*wordpress(args.wordpress, s)) for s in ("development", "test")}
    else:
        routes = profile.load(args.profile) if args.profile else None
        report = Attribution()
        with args.labelled.open(encoding="utf-8") as stream:
            for label, req in records(stream):
                report.add(engine.analyze(req, route_policy=(routes, "known_routes")), label)
        output = report.report()
    print(json.dumps(output, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
