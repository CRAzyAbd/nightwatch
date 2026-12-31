"""Retrospective lab-only sensitivity of owner-defined string limits."""
import argparse
import json
from pathlib import Path
from unittest.mock import patch

from benchmark import api_coverage, api_shadow, public_apps
from benchmark.precision import Paired
from core import engine, profile


def evaluate(folder, split):
    training, events, routes = api_coverage.sample(folder, split)
    results = {}
    for padding in (.25, .5):
        candidate = api_shadow.fit(training, routes, padding)
        for spec in candidate.values():
            if "shadow_string_lengths" in spec:
                spec["json"]["string_length"] = spec.pop("shadow_string_lengths")
        candidate = profile.parse(json.dumps(candidate))
        paired = Paired()
        for _, key, label in events:
            req = public_apps.request(key)
            before, after = (engine.analyze(req, route_policy=(policy, "known_routes"))["verdict"]
                             for policy in (routes, candidate))
            paired.add(label, before, after)
        report = paired.report()
        results[str(padding)] = dict(baseline=report["baseline"]["confusion"],
                                     candidate=report["candidate"]["confusion"],
                                     changes=report["changed_blocks"], budget_holds=report["budget_holds"])
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    args = parser.parse_args()
    with patch.multiple(engine, ML_AVAILABLE=False, DRIFT_AVAILABLE=False):
        print(json.dumps({s: evaluate(args.folder, s) for s in ("development", "test")},
                         indent=2, sort_keys=True))
