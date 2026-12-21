"""Retrospective sensitivity check. No resource list is exported or installed."""
import argparse
import json
from pathlib import Path

from benchmark.attribution import wordpress
from benchmark.precision import Paired
from benchmark.public_apps import request
from core import engine


def evaluate(routes, scored):
    # This is a benchmark hypothesis only. Deployments must review each resource.
    candidate = {}
    for key, spec in routes.items():
        if key.startswith("GET /") and not key.lower().endswith(("/", ".php", ".asp", ".aspx", ".jsp", ".cgi")):
            candidate[key] = dict(spec, review_bare_flag=True)
        else:
            candidate[key] = spec
    paired = Paired()
    different = set()
    for (label, key), n in scored.items():
        req = request(key)
        old, new = (engine.analyze(req, route_policy=(policy, "known_routes"))["verdict"]
                    for policy in (routes, candidate))
        paired.add(label, old, new, n)
        if new != old:
            different.add(key)
    report = paired.report()
    report["changed_inputs"] = len(different)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--split", choices=("development", "test"), required=True)
    args = parser.parse_args()
    engine.ML_AVAILABLE = engine.DRIFT_AVAILABLE = False
    print(json.dumps(evaluate(*wordpress(args.folder, args.split)), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
