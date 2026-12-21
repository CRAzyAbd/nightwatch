"""Paired rules-only comparison of frozen partial profiles. Report aggregates only."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path

from benchmark.precision import Paired
from benchmark.public_apps import lab_rows, request, sr_rows
from core import engine, profile


def compare(rows):
    groups = defaultdict(Counter)
    for app, phase, label, key in rows:
        if phase == "fit" and label != "benign":
            raise ValueError("Only benign training data permitted")
        groups[app, phase][label, key] += 1
    result = {}
    for app in sorted({app for app, _ in groups}):
        training = groups[app, "fit"]
        routes = profile.learn((request(key) for _, key in training.elements()),
                               structured=True, required_forms=True)
        prior = {k: {name: v for name, v in spec.items() if name != "required_form"}
                 for k, spec in routes.items()}
        pairs, distinct = Paired(), Paired()
        changes = set()
        score = groups[app, "score"]
        for (label, key), weight in score.items():
            req = request(key)
            old, new = (engine.analyze(req, route_policy=(policy, "known_routes"))["verdict"]
                        for policy in (prior, routes))
            pairs.add(label, old, new, weight)
            if old != new:
                changes.add(key)
            other = "benign" if label == "malicious" else "malicious"
            if ("benign", key) not in training and (other, key) not in score:
                distinct.add(label, old, new)
        report = pairs.report()
        report["distinct_changes"] = len(changes)
        report["distinct_unseen"] = distinct.report()
        report["routes_with_required_fields"] = sum("required_form" in spec for spec in routes.values())
        if (app, "drift") in groups:
            later = groups[app, "drift"]
            report["later_benign"] = {"total": later.total(), "false_blocks": sum(
                n for (label, key), n in later.items()
                if engine.analyze(request(key), route_policy=(routes, "known_routes"))["blocked"])}
        result[app] = report
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--split", choices=("development", "test"), required=True)
    args = parser.parse_args()
    engine.ML_AVAILABLE = engine.DRIFT_AVAILABLE = False
    results = compare(lab_rows(args.folder / "testbed_corpus.tar.gz", args.split))
    results.update(compare(sr_rows(args.folder / "srbh.csv", args.split)))
    print(json.dumps(results, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
