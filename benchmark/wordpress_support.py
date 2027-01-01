"""Score a frozen July 18 label-support hypothesis on July 19 and later days."""
import argparse
from collections import Counter
import json
from pathlib import Path

from benchmark.attribution import wordpress
from benchmark.flag_replay import policies
from benchmark.public_apps import request, sr_rows
from core import engine


def evaluate(folder):
    routes, prior = wordpress(folder, "development")
    _, policy = policies(routes, assets=True)
    supported = {key for (label, key), n in prior.items()
                 if label == "benign" and n >= 2 and ("malicious", key) not in prior}
    decisions = {}
    days = {}
    for _, stage, label, record in sr_rows(folder / "srbh.csv", "test", with_context=True):
        if stage == "fit":
            continue
        timestamp, _, key = record
        counts = days.setdefault(timestamp[:2], Counter(rows=0, supported=0,
                                                        benign_blocks=0, malicious_blocks=0))
        counts["rows"] += 1
        if key not in supported:
            continue
        counts["supported"] += 1
        if key not in decisions:
            decisions[key] = engine.analyze(request(key), route_policy=(policy, "known_routes"))["blocked"]
        if decisions[key]:
            counts[label + "_blocks"] += 1
    return {"development_keys": len(supported), "by_july_day": days}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    args = parser.parse_args()
    engine.ML_AVAILABLE = engine.DRIFT_AVAILABLE = False
    print(json.dumps(evaluate(args.folder), indent=2, sort_keys=True))
