"""Offline review simulation for recurring WordPress rule-match shapes."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path

from benchmark.attribution import wordpress
from benchmark.flag_replay import policies
from benchmark.public_apps import request, sr_rows
from core import engine


def shape(key, result):
    blockers = [rule for rule in result["matched_rules"]
                if engine.SEVERITY_SCORE[rule["severity"]] >= engine.BLOCK_THRESHOLD]
    if not result["blocked"] or len(blockers) != 1:
        return None
    rule = blockers[0]
    method, url, body, _ = key
    path, _, query = url.partition("?")
    depth = sum(bool(part) for part in path.split("/"))
    verb = method if method in {"GET", "HEAD", "POST", "PUT", "DELETE", "PATCH"} else "other"
    return (rule["id"], rule.get("context") or rule.get("location", "profile"),
            verb, str(min(depth, 5)), "query" if query else "no-query",
            "body" if body else "no-body")


def evaluate(folder):
    routes, development = wordpress(folder, "development")
    _, policy = policies(routes, assets=True)

    def classify(key):
        result = engine.analyze(request(key), route_policy=(policy, "known_routes"))
        return shape(key, result), result["blocked"]

    groups = defaultdict(Counter)
    for (label, key), count in development.items():
        group, _ = classify(key)
        if group:
            groups[group][label] += count
            groups[group][label + "_distinct"] += 1
    # Set criteria before evaluating later observations. Never update from their labels.
    candidates = {group for group, counts in groups.items()
                  if counts["benign_distinct"] >= 5 and counts["malicious"] == 0}
    days = defaultdict(Counter)
    for _, stage, label, record in sr_rows(folder / "srbh.csv", "test", with_context=True):
        if stage != "fit":
            timestamp, _, key = record
            days[timestamp[:2]][label, key] += 1
    report = {}
    outcomes = defaultdict(Counter)
    for day, rows in sorted(days.items()):
        totals = Counter(benign_blocks=0, malicious_blocks=0, removed_benign=0, removed_malicious=0)
        for (label, key), count in rows.items():
            group, blocked = classify(key)
            if blocked:
                totals[label + "_blocks"] += count
            if group in candidates:
                totals["removed_" + label] += count
                outcomes[group][label] += count
                if all((prior, key) not in development for prior in ("benign", "malicious")):
                    totals["removed_unseen_" + label] += count
        report[day] = totals
    return {"by_july_day": report, "candidates": [
        {"shape": group, "development": groups[group], "later": outcomes[group]}
        for group in sorted(candidates)]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    args = parser.parse_args()
    engine.ML_AVAILABLE = engine.DRIFT_AVAILABLE = False
    print(json.dumps(evaluate(args.folder), indent=2, sort_keys=True))
