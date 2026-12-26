"""Choose per-application priority cutoffs on development data only."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
from unittest.mock import patch

from benchmark import portable
from benchmark.metrics import interval
from core import engine
from ml.portable import MAX_BYTES, PortableEnsemble

BUDGET = .01


def choose(rows):
    """Lowest four-decimal priority threshold meeting the development budget."""
    benign = Counter(p for label, p in rows if label == "benign")
    n = sum(benign.values())
    if not n or interval(0, n)[1] > BUDGET:
        return None, "insufficient_benign"
    threshold = engine.ML_REVIEW_THRESHOLD
    hits = sum(count for p, count in benign.items() if p >= threshold)
    for score in sorted(benign):
        if score < threshold:
            continue
        if interval(hits, n)[1] <= BUDGET:
            break
        hits -= benign[score]
        threshold = round(score + .0001, 4)
    if threshold > 1 or not any(label == "malicious" and p >= threshold for label, p in rows):
        return None, "no_viable_priority"
    return threshold, None


def stats(rows, cutoff):
    data = {}
    for label in ("benign", "malicious"):
        scores = [p for cls, p in rows if cls == label]
        eligible = sum(engine.needs_ml_review(False, p) for p in scores)
        count = sum(cutoff is not None and p >= cutoff for p in scores)
        data[label] = dict(rule_misses=len(scores), reviews=eligible, priority=count,
                           remaining=eligible-count, priority_wilson95=interval(count, len(scores)))
    return data


def evaluate(folder, raw):
    model = PortableEnsemble(raw)
    def scores(records, reserved):
        for label, req in records:
            if json.dumps(req, sort_keys=True) in reserved:
                continue
            result = engine.analyze(req, route_policy=(None, "monitor"))
            if not result["matched_rules"]:
                yield label, model.predict(result["features"])["attack_probability"]

    def inputs(split, limit):
        return {app: rows for app, _, rows in portable.select(
            portable.candidates(folder, Counter(), split), limit)}

    dev = inputs("development", 3000)
    results = {}
    with patch.multiple(engine, ML_AVAILABLE=False, DRIFT_AVAILABLE=False):
        for app, test in inputs("test", 2000).items():
            reserved = {json.dumps(req, sort_keys=True) for _, req in test}
            training = list(scores(dev[app], reserved))
            cutoff, reason = choose(training)
            validation = stats(list(scores(test, set())), cutoff)
            bounds = validation["benign"]["priority_wilson95"]
            if cutoff is not None:
                if not bounds or bounds[1] > BUDGET:
                    reason = "test_budget_exceeded"
                elif validation["malicious"]["priority"] == 0:
                    reason = "no_test_positives"
            results[app] = dict(threshold=cutoff, hold=reason, development=stats(training, cutoff),
                                test=validation)
    return dict(bundle_sha256=hashlib.sha256(raw).hexdigest(), budget=BUDGET, results=results)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("bundle", type=Path)
    args = parser.parse_args()
    with args.bundle.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    with patch.dict("os.environ", WORDPRESS_BLOCKS="0", WOOCOMMERCE_CART_TOKENS="0"):
        print(json.dumps(evaluate(args.folder, raw), indent=2, sort_keys=True))
