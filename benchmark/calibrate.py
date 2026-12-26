"""Retrain and calibrate in memory. Emit aggregate advisory metrics only."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
from unittest.mock import patch

from benchmark.portable import candidates, select
from core import engine, feature_extractor
from ml.portable import FEATURES, MAX_BYTES, PortableEnsemble
from ml.voting import WEIGHTS, vote


def vector(features):
    return tuple(features[k] for k in FEATURES)


def unique_training(rows, reserved):
    labels, conflicts, counts = {}, set(), Counter()
    for key, label in rows:
        counts["selected"] += 1
        if key in reserved:
            counts["reserved_rows"] += 1
        elif labels.setdefault(key, label) != label:
            conflicts.add(key)
    counts["conflicting_vectors"] = len(conflicts)
    return [(key, labels[key]) for key in sorted(labels.keys() - conflicts)], counts


def fit(rows, test):
    import numpy as np
    from sklearn.linear_model import LogisticRegression
    from sklearn.model_selection import train_test_split
    from sklearn.preprocessing import StandardScaler
    from ml.trainer import build_models

    x, y = map(np.asarray, zip(*rows))
    train, cal, labels, targets = train_test_split(x, y, test_size=.25, stratify=y, random_state=42)
    scaler = StandardScaler().fit(train)
    inputs = scaler.transform(np.vstack((cal, test)))
    scores = np.zeros(len(inputs))
    for name, estimator in build_models().items():
        estimator.set_params(n_jobs=1)
        estimator.fit(scaler.transform(train), labels)
        scores += WEIGHTS[name] * estimator.predict_proba(inputs)[:, 1]
    sigmoid = LogisticRegression().fit(scores[:len(cal), None], targets)
    if sigmoid.coef_[0, 0] <= 0:
        raise ValueError("Calibration reversed score order")
    raw = scores[len(cal):]
    calibrated = sigmoid.predict_proba(raw[:, None])[:, 1]
    return dict(train=len(train), calibration=len(cal), train_positive=int(sum(labels)),
                calibration_positive=int(sum(targets))), raw.tolist(), calibrated.tolist()


def summarize(rows, scores):
    errors, counts = 0, Counter()
    for (_, label, _, matched), prob in zip(rows, scores, strict=True):
        errors += (prob - label) ** 2
        if engine.needs_ml_review(matched, round(prob, 4)):
            counts["positive" if label else "benign"] += 1
    return dict(benign_reviews=counts["benign"], positive_reviews=counts["positive"],
                brier=round(errors / len(rows), 5))


def evaluate(folder, bundle):
    excluded, samples, conflicts = Counter(), [], {}
    with patch.multiple(engine, ML_AVAILABLE=False, DRIFT_AVAILABLE=False):
        for app, count, records in select(candidates(folder, excluded), 2000):
            conflicts[app] = count
            for label, req in records:
                result = engine.analyze(req, route_policy=(None, "monitor"))
                samples.append((app, int(label == "malicious"), vector(result["features"]),
                                bool(result["matched_rules"])))
    test = [s[2] for s in samples]
    dev_excluded = Counter()
    development = select(candidates(folder, dev_excluded, "development"), 3000)
    rows, stats = unique_training(((vector(feature_extractor.extract(req)), int(label == "malicious"))
                                  for _, _, records in development for label, req in records), set(test))
    folds, raw, calibrated = fit(rows, test)
    baseline = PortableEnsemble(bundle)
    original = [vote(baseline.probabilities(x))["attack_probability"] for x in test]
    results = {}
    for app in ["all", *sorted(conflicts)]:
        idx = [i for i, row in enumerate(samples) if app == "all" or row[0] == app]
        subset = [samples[i] for i in idx]
        results[app] = dict(samples=len(idx), positive=sum(r[1] for r in subset),
                            eligible_positive=sum(r[1] and not r[3] for r in subset),
                            eligible_benign=sum(not r[1] and not r[3] for r in subset))
        for name, probs in (("original", original), ("retrained", raw), ("calibrated", calibrated)):
            results[app][name] = summarize(subset, [probs[i] for i in idx])
    return dict(bundle_sha256=hashlib.sha256(bundle).hexdigest(), development={**stats, **folds},
                waf_excluded=dict(test=excluded, development=dev_excluded), test_conflicts=conflicts,
                threshold=engine.ML_REVIEW_THRESHOLD, results=results)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("bundle", type=Path)
    args = parser.parse_args()
    with args.bundle.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    with patch.dict("os.environ", WORDPRESS_BLOCKS="0", WOOCOMMERCE_CART_TOKENS="0"):
        print(json.dumps(evaluate(args.folder, raw), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
