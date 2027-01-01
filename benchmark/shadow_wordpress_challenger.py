"""Pair the frozen SQL challenger with the July 19 rules-only block queue."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

from benchmark.train_wordpress_challenger import examples
from benchmark.wordpress_sql_challenger import probability
from core import engine


def evaluate(folder, bundle, fixture):
    raw = bundle.read_bytes()
    model = json.loads(raw)
    development = {v for _, v, _, _ in examples(folder, "development")}
    development.update(tuple(row["features"]) for row in
                       json.loads(fixture.read_text())["sql_validation"]["observations"]
                       if row["action"] in ("sql_search", "sql_title"))
    counts = {label: Counter(blocks=0, sole_blocks=0, proposed_reviews=0, unseen_reviews=0)
              for label in ("benign", "malicious")}
    for label, values, count, sole in examples(folder, "test"):
        bucket = counts[label]
        bucket["blocks"] += count
        if sole:
            bucket["sole_blocks"] += count
            if probability(model, values) < model["review_below"]:
                bucket["proposed_reviews"] += count
                if values not in development:
                    bucket["unseen_reviews"] += count
    return dict(bundle_sha256=hashlib.sha256(raw).hexdigest(), july_19=counts,
                passes_replay=counts["benign"]["proposed_reviews"] > 0 and counts["malicious"]["proposed_reviews"] == 0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("folder", "bundle", "fixture"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    engine.ML_AVAILABLE = engine.DRIFT_AVAILABLE = False
    print(json.dumps(evaluate(args.folder, args.bundle, args.fixture), indent=2, sort_keys=True))
