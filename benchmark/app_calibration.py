"""Evaluate per-application sigmoid calibration offline, never export a model."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
from unittest.mock import patch

from benchmark.calibrate import screen, summarize, unique_training, vector
from benchmark.portable import select, candidates
from core import engine
from ml.portable import FEATURES, MAX_BYTES, PortableEnsemble

MIN_CLASS = 30
BUDGET = .01


def metrics(rows, scores):
    # Equal-width probability bins, weighted by their sample frequencies.
    residuals = [0.] * 10
    for row, score in zip(rows, scores, strict=True):
        residuals[min(9, int(score * 10))] += score - row[1]
    return dict(summarize(rows, scores), ece10=round(sum(map(abs, residuals)) / len(rows), 5))


def compare(training, test, predict):
    train = Counter(y for _, y in training)
    counts = Counter(row[1] for row in test)
    result = dict(development=[train[0], train[1]], test=[counts[0], counts[1]], hold=[])
    if test:
        raw = [predict(row[2]) for row in test]
        result["baseline"] = metrics(test, raw)
    for stage in ("development", "test"):
        if min(result[stage]) < MIN_CLASS:
            result["hold"].append("insufficient_" + stage)
    if result["hold"]:
        return result
    from sklearn.linear_model import LogisticRegression
    model = LogisticRegression().fit([[predict(key)] for key, _ in training], [y for _, y in training])
    if model.coef_[0, 0] <= 0:
        result["hold"].append("non_increasing")
        return result
    scores = model.predict_proba([[p] for p in raw])[:, 1].tolist()
    result["candidate"] = metrics(test, scores)
    result.update(screen(test, raw, scores, BUDGET))
    for name in ("brier", "ece10"):
        if result["candidate"][name] >= result["baseline"][name]:
            result["hold"].append(name + "_not_improved")
    return result


def evaluate(folder, raw):
    model = PortableEnsemble(raw)

    def predict(key):
        return model.predict(dict(zip(FEATURES, key, strict=True)))["attack_probability"]

    def extract(app, records):
        for label, request in records:
            result = engine.analyze(request, route_policy=(None, "monitor"))
            yield app, int(label == "malicious"), vector(result["features"]), bool(result["matched_rules"])

    results = {}
    with patch.multiple(engine, ML_AVAILABLE=False, DRIFT_AVAILABLE=False):
        dev = {app: records for app, _, records in select(candidates(folder, Counter(), "development"), 3000)}
        for app, conflicts, records in select(candidates(folder, Counter(), "test"), 2000):
            test = list(extract(app, records))
            training, exclusions = unique_training(
                ((key, y) for _, y, key, matched in extract(app, dev.get(app, [])) if not matched),
                {row[2] for row in test})
            eligible = [row for row in test if not row[3]]
            results[app] = dict(compare(training, eligible, predict), development_filter=exclusions,
                                test_rule_matches=len(test)-len(eligible), conflicting_test_requests=conflicts)
    return dict(bundle_sha256=hashlib.sha256(raw).hexdigest(), minimum_per_class=MIN_CLASS,
                class_order=["benign", "malicious"], benign_review_budget=BUDGET, applications=results)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("bundle", type=Path)
    args = parser.parse_args()
    with args.bundle.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    with patch.dict("os.environ", WORDPRESS_INLINE="0", WORDPRESS_BLOCKS="0", WOOCOMMERCE_CART_TOKENS="0"):
        print(json.dumps(evaluate(args.folder, raw), indent=2, sort_keys=True))
