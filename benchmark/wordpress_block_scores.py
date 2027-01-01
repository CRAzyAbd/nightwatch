"""Measure model disagreement on the existing WordPress block queue."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

from benchmark.attribution import wordpress
from benchmark.flag_replay import policies
from benchmark.public_apps import request
from core import engine
from ml.portable import MAX_BYTES, PortableEnsemble


def evaluate(folder, bundle):
    with bundle.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    model = PortableEnsemble(raw)
    routes, rows = wordpress(folder, "test")
    _, policy = policies(routes, assets=True)
    bands = {name: Counter(benign=0, malicious=0) for name in ("below_0.10", "0.10_to_below_0.85", "0.85_up")}
    scores = {"benign": Counter(), "malicious": Counter()}
    for (label, key), count in rows.items():
        decision = engine.analyze(request(key), route_policy=(policy, "known_routes"))
        if decision["blocked"]:
            score = model.predict(decision["features"])["attack_probability"]
            band = "below_0.10" if score < .10 else "0.85_up" if score >= .85 else "0.10_to_below_0.85"
            bands[band][label] += count
            scores[label][score] += count
    lowest_positive = min(scores["malicious"], default=None)
    below_all_positives = (sum(n for score, n in scores["benign"].items() if score < lowest_positive)
                           if lowest_positive is not None else None)
    return {"bundle_sha256": hashlib.sha256(raw).hexdigest(), "july_19_blocked_rows": bands,
            "benign_below_every_malicious_score": below_all_positives}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("bundle", type=Path)
    args = parser.parse_args()
    engine.ML_AVAILABLE = engine.DRIFT_AVAILABLE = False
    print(json.dumps(evaluate(args.folder, args.bundle), indent=2, sort_keys=True))
