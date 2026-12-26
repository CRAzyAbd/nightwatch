"""Retrain and calibrate in memory. Emit aggregate advisory metrics only."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
from unittest.mock import patch

from benchmark.metrics import interval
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


def screen(rows, original, candidate, budget):
    """Compare individual review decisions, including changes hidden by net totals."""
    if not 0 <= budget <= 1:
        raise ValueError("Expected a fraction")
    counts = Counter()
    for (_, label, _, matched), old, new in zip(rows, original, candidate, strict=True):
        if matched:
            continue
        before = engine.needs_ml_review(False, round(old, 4))
        after = engine.needs_ml_review(False, round(new, 4))
        kind = "positive" if label else "benign"
        counts[kind] += 1
        counts[kind + "_reviews"] += after
        if before != after:
            counts[("added_" if after else "lost_") + kind] += 1
    bounds = interval(counts["benign_reviews"], counts["benign"])
    reasons = []
    if not counts["positive"] or not counts["positive_reviews"]:
        reasons.append("no_positive_reviews")
    if counts["lost_positive"]:
        reasons.append("lost_positive_reviews")
    if counts["added_benign"]:
        reasons.append("new_benign_reviews")
    if not counts["lost_benign"]:
        reasons.append("no_benign_reduction")
    if bounds is None or bounds[1] > budget:
        reasons.append("benign_review_budget")
    return dict(changes={k: counts[k] for k in ("added_positive", "lost_positive",
                                               "added_benign", "lost_benign")},
                benign_wilson95=bounds, hold=reasons)


def paired_scores(folder, bundle, *, extra=()):
    requests = []
    excluded, samples, conflicts = Counter(), [], {}
    with patch.multiple(engine, ML_AVAILABLE=False, DRIFT_AVAILABLE=False):
        for app, count, records in select(candidates(folder, excluded), 2000):
            conflicts[app] = count
            for label, req in records:
                result = engine.analyze(req, route_policy=(None, "monitor"))
                requests.append(req)
                samples.append((app, int(label == "malicious"), vector(result["features"]),
                                bool(result["matched_rules"])))
    test = [s[2] for s in samples]
    dev_excluded = Counter()
    development = select(candidates(folder, dev_excluded, "development"), 3000)
    rows, stats = unique_training(((vector(feature_extractor.extract(req)), int(label == "malicious"))
                                  for _, _, records in development for label, req in records), set(test))
    # Optional future rows are appended after all development exclusions.
    # They must never affect training, calibration, or the original test sample.
    with patch.multiple(engine, ML_AVAILABLE=False, DRIFT_AVAILABLE=False):
        for app, label, req in extra:
            result = engine.analyze(req, route_policy=(None, "monitor"))
            features = vector(result["features"])
            requests.append(req)
            samples.append((app, int(label == "malicious"), features, bool(result["matched_rules"])))
            test.append(features)
    folds, raw, calibrated = fit(rows, test)
    baseline = PortableEnsemble(bundle)
    original = [vote(baseline.probabilities(x))["attack_probability"] for x in test]
    metadata = dict(bundle_sha256=hashlib.sha256(bundle).hexdigest(), development={**stats, **folds},
                    waf_excluded=dict(test=excluded, development=dev_excluded), test_conflicts=conflicts,
                    threshold=engine.ML_REVIEW_THRESHOLD)
    return metadata, samples, requests, original, raw, calibrated


def evaluate(folder, bundle, budget=.01):
    metadata, samples, _, original, raw, calibrated = paired_scores(folder, bundle)
    conflicts = metadata["test_conflicts"]
    results = {}
    for app in ["all", *sorted(conflicts)]:
        idx = [i for i, row in enumerate(samples) if app == "all" or row[0] == app]
        subset = [samples[i] for i in idx]
        results[app] = dict(samples=len(idx), positive=sum(r[1] for r in subset),
                            eligible_positive=sum(r[1] and not r[3] for r in subset),
                            eligible_benign=sum(not r[1] and not r[3] for r in subset))
        for name, probs in (("original", original), ("retrained", raw), ("calibrated", calibrated)):
            results[app][name] = summarize(subset, [probs[i] for i in idx])
            if app != "all" and name != "original":
                results[app][name]["screen"] = screen(subset, [original[i] for i in idx],
                                                      [probs[i] for i in idx], budget)
    return dict(metadata, benign_review_budget=budget, results=results)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--budget", type=float, default=.01, help="Eligible benign review fraction")
    parser.add_argument("--require", choices=("retrained", "calibrated"),
                        help="Exit 1 if any application fails the paired advisory screen")
    args = parser.parse_args()
    if not 0 <= args.budget <= 1:
        parser.error("Expected a budget between 0 and 1")
    with args.bundle.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    with patch.dict("os.environ", WORDPRESS_BLOCKS="0", WOOCOMMERCE_CART_TOKENS="0"):
        report = evaluate(args.folder, raw, args.budget)
    print(json.dumps(report, indent=2, sort_keys=True))
    if args.require and any(data[args.require]["screen"]["hold"]
                            for app, data in report["results"].items() if app != "all"):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
