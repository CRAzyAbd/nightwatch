"""Attribute benign blocks to ambiguity and recurrence across labeled days."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re

from benchmark.attribution import wordpress
from benchmark.flag_replay import policies
from benchmark.precision import Paired
from benchmark.public_apps import request
from core import engine, profile


def evaluate(folder):
    _, prior = wordpress(folder, "development")
    routes, later = wordpress(folder, "test")
    _, policy = policies(routes, assets=True)
    groups = {}
    support = {n: Counter(benign=0, malicious=0) for n in (2, 5, 10, 20)}
    prior_benign_blocks = Counter(benign=0, malicious=0)
    for (label, key), count in later.items():
        prior_benign = ("benign", key) in prior and ("malicious", key) not in prior
        if label != "benign" and not prior_benign:
            continue
        result = engine.analyze(request(key), route_policy=(policy, "known_routes"))
        if not result["blocked"]:
            continue
        if prior_benign:
            prior_benign_blocks[label] += count
            for minimum, counts in support.items():
                if prior["benign", key] >= minimum:
                    counts[label] += count
        if label != "benign":
            continue
        blockers = sorted(rule["id"] for rule in result["matched_rules"]
                          if engine.SEVERITY_SCORE[rule["severity"]] >= engine.BLOCK_THRESHOLD)
        group = groups.setdefault("+".join(blockers) or "unattributed", Counter())
        if ("malicious", key) in later or ("malicious", key) in prior:
            category = "also_labeled_malicious"
        elif ("benign", key) in prior:
            category = "previously_benign_only"
        else:
            category = "new_visible_input"
        group[category] += count
    totals = sum(groups.values(), Counter())
    return dict(benign_blocks=sum(totals.values()), totals=totals, by_blocking_rules=groups,
                blocked_with_only_prior_benign_labels=prior_benign_blocks,
                blocked_by_minimum_prior_benign_observations=support)


def replay_rsd(folder, split):
    routes, scored = wordpress(folder, split)
    _, baseline = policies(routes, assets=True)
    candidate = dict(baseline)
    reviewed = set()
    for route, spec in baseline.items():
        if (re.fullmatch(r"GET /(?:[A-Za-z0-9_-]+/)*xmlrpc\.php", route)
                and set(spec) == {"limits", "numeric"}):
            updated = dict(spec, review_rsd=True)
            profile.parse(json.dumps({route: updated}))
            candidate[route] = updated
            reviewed.add(route)
    paired = Paired()
    eligible = Counter()
    for (label, key), count in scored.items():
        req = request(key)
        old = engine.analyze(req, route_policy=(baseline, "known_routes"))["verdict"]
        method, url, body, _ = key
        path, _, query = url.partition("?")
        new = old
        if method.upper() + " " + path in reviewed:
            new = engine.analyze(req, route_policy=(candidate, "known_routes"))["verdict"]
            if query == "rsd" and not body:
                eligible[label] += count
        paired.add(label, old, new, count)
    return dict(reviewed_routes=len(reviewed), literal_discovery_requests=eligible,
                comparison=paired.report())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--rsd-replay", action="store_true")
    args = parser.parse_args()
    engine.ML_AVAILABLE = engine.DRIFT_AVAILABLE = False
    report = ({split: replay_rsd(args.folder, split) for split in ("development", "test")}
              if args.rsd_replay else evaluate(args.folder))
    print(json.dumps(report, indent=2, sort_keys=True))
