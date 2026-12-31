"""Classify blocked inputs by sole blocking rule, location and label conflict."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
from unittest.mock import patch

from benchmark.attribution import wordpress
from benchmark.flag_replay import policies
from benchmark.public_apps import request
from core import engine, inspection

PATTERNS = {rule.id: rule.pattern for rule in engine.RULES}


def classify(result, key):
    rules = {r["id"] for r in result["matched_rules"]
             if engine.SEVERITY_SCORE[r["severity"]] >= engine.BLOCK_THRESHOLD}
    if len(rules) != 1:
        return "multiple" if rules else "unattributed"
    rule, = rules
    method, url, body, mime = key
    path, _, query = url.partition("?")
    if rule == "PROFILE_FIELD" and method == "GET" and not body and path.endswith("/"):
        if re.fullmatch("[a-zA-Z0-9_-]{1,32}", query):
            return rule + ("/root_flag" if path == "/" else "/directory_flag")
    if rule not in PATTERNS:
        return rule
    parts = {"path": path, "query": query, "body": body, "media_type": mime}
    hits = [k for k, v in parts.items() if PATTERNS[rule].search(inspection.normalize(v))]
    return rule + "/" + ("+".join(hits) or "combined")


def evaluate(folder, split, *, context=False):
    routes, rows = wordpress(folder, split)
    _, candidate = policies(routes, assets=True)
    groups = defaultdict(Counter)
    with patch.multiple(engine, ML_AVAILABLE=False, DRIFT_AVAILABLE=False):
        for (label, key), n in rows.items():
            result = engine.analyze(request(key), route_policy=(candidate, "known_routes"))
            if not result["blocked"]:
                continue
            cause = classify(result, key)
            if context and cause != "multiple":
                for rule in result["matched_rules"]:
                    if "context" in rule:
                        cause = rule["id"] + "/" + rule["context"]
            counts = groups[cause]
            counts[label] += n
            counts[label + "_distinct"] += 1
            other = "benign" if label == "malicious" else "malicious"
            if (other, key) in rows:
                counts[label + "_conflicting"] += n
    return groups


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--context", action="store_true")
    args = parser.parse_args()
    print(json.dumps({s: evaluate(args.folder, s, context=args.context) for s in ("development", "test")}, indent=2, sort_keys=True))
