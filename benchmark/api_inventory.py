"""Offline comparison of partial and explicitly closed crAPI route inventories."""
import argparse
from collections import Counter
import json
from pathlib import Path

from benchmark import public_apps, portable
from benchmark.precision import Paired
from core import engine, profile

# A deployment needs owner confirmation that these GET inventories are complete.
PREFIXES = ("/identity/api", "/community/api", "/workshop/api")


def inventories(training):
    partial = profile.learn(training, structured=True)
    proposed = dict(partial)
    for prefix in PREFIXES:
        proposed["!GET " + prefix] = {"closed": True}
    closed = profile.parse(json.dumps(proposed))
    return partial, closed


def evaluate(folder, split):
    training, scored = [], Counter()
    for app, stage, label, key in public_apps.lab_rows(folder / "testbed_corpus.tar.gz", split):
        if app != "crapi":
            continue
        if stage == "fit":
            if label != "benign":
                raise ValueError("Only reviewed benign requests may inform the draft")
            training.append(public_apps.request(key))
        if stage == "score":
            scored[label, key] += 1
    partial, closed = inventories(training)
    records = [(label, public_apps.request(k), n) for (label, k), n in scored.items()]
    _, conflicts, unique = next(portable.select((("crapi", label, req) for label, req, _ in records), len(scored)))
    reports = {}
    for name, rows in (("all", records), ("distinct", [(label, req, 1) for label, req in unique])):
        baseline, scoped = Paired(), Paired()
        reasons = Counter()
        for label, req, count in rows:
            rules, old, new = (engine.analyze(req, route_policy=(r, "known_routes"))
                               for r in (None, partial, closed))
            baseline.add(label, rules["verdict"], new["verdict"], count)
            scoped.add(label, old["verdict"], new["verdict"], count)
            if new["blocked"]:
                reasons[label + "_" + new["matched_rules"][-1]["id"]] += count
        reports[name] = dict(rules_to_closed=baseline.report(), partial_to_closed=scoped.report(),
                             block_reasons=dict(reasons))
    return dict(training_rows=len(training), routes=len(partial), conflicting_inputs=conflicts, **reports)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    args = parser.parse_args()
    engine.ML_AVAILABLE = engine.DRIFT_AVAILABLE = False
    print(json.dumps({s: evaluate(args.folder, s) for s in ("development", "test")}, indent=2, sort_keys=True))
