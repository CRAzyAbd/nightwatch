"""Retrospective sensitivity check. No resource list is exported or installed."""
import argparse
import json
from pathlib import Path

from benchmark.attribution import wordpress
from benchmark.precision import Paired
from benchmark.public_apps import request
from core import engine, profile


def policies(routes, *, empty_comment=False, assets=False):
    empty_comment = empty_comment or assets
    # This is a benchmark hypothesis only. Deployments must review each resource.
    candidate = {}
    for key, spec in routes.items():
        if key.startswith("GET /") and not key.lower().endswith(("/", ".php", ".asp", ".aspx", ".jsp", ".cgi")):
            candidate[key] = dict(spec, review_bare_flag=True)
        elif empty_comment and key.startswith("GET /") and key.endswith("/wp-comments-post.php"):
            candidate[key] = dict(spec, review_empty_comment=True)
        else:
            candidate[key] = spec
    if empty_comment:
        # Evaluate the new option against the previous reviewed flag candidate.
        for key, spec in candidate.items():
            if spec.get("review_empty_comment"):
                profile.parse(json.dumps({key: spec}))
        routes = {k: routes[k] if v.get("review_empty_comment") else v for k, v in candidate.items()}
    if assets:
        routes = candidate
        candidate = dict(routes)
        extensions = (".js", ".css", ".png", ".jpg", ".gif", ".woff", ".woff2", ".svg", ".ico")
        for key, spec in routes.items():
            if (key.startswith("GET /") and key.lower().endswith(extensions)
                    and not profile.has_write_route(routes, key[4:])):
                updated = dict(spec, read_only=True)
                profile.parse(json.dumps({key: updated}))
                candidate[key] = updated
    return routes, candidate


def evaluate(routes, scored, *, empty_comment=False, assets=False):
    routes, candidate = policies(routes, empty_comment=empty_comment, assets=assets)
    paired = Paired()
    different = set()
    for (label, key), n in scored.items():
        req = request(key)
        old = engine.analyze(req, route_policy=(routes, "known_routes"))["verdict"]
        new = engine.analyze(req, route_policy=(candidate, "known_routes"))["verdict"]
        paired.add(label, old, new, n)
        if new != old:
            different.add(key)
    report = paired.report()
    report["changed_inputs"] = len(different)
    if assets:
        report["read_only_routes"] = sum(bool(spec.get("read_only")) for spec in candidate.values())
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--assets", action="store_true")
    parser.add_argument("--empty-comment", action="store_true")
    parser.add_argument("--split", choices=("development", "test"), required=True)
    args = parser.parse_args()
    engine.ML_AVAILABLE = engine.DRIFT_AVAILABLE = False
    print(json.dumps(evaluate(*wordpress(args.folder, args.split), empty_comment=args.empty_comment, assets=args.assets), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
