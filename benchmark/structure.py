"""Paired offline ablation of structural features, with identical training rows."""
import argparse
from collections import Counter
import json
from pathlib import Path
from unittest.mock import patch

from benchmark.calibrate import fit, screen, summarize, unique_training, vector
from benchmark.portable import candidates, select
from core import engine, feature_extractor
from ml.structure import extract


def training_rows(records, reserved):
    # Dedupe and exclude on the original vector for BOTH arms. Choose a
    # deterministic structural representative without using the label.
    extra = {}

    def base_rows():
        for key, shape, y in records:
            extra[key] = min(shape, extra.get(key, shape))
            yield key, y

    base, stats = unique_training(base_rows(), reserved)
    return base, [(key + extra[key], y) for key, y in base], stats


def shape(req):
    return tuple(extract(req).values())


def supplemental(old, new):
    # Preserve existing reviews. Only consider an additional high-confidence
    # signal with corroboration from the original ensemble.
    return max(old, new) if old >= .5 and new >= .99 else old


def evaluate(folder):
    samples, extended = [], []
    with patch.multiple(engine, ML_AVAILABLE=False, DRIFT_AVAILABLE=False):
        for app, _, records in select(candidates(folder, Counter()), 2000):
            for label, req in records:
                result = engine.analyze(req, route_policy=(None, "monitor"))
                key = vector(result["features"])
                samples.append((app, int(label == "malicious"), key, bool(result["matched_rules"])))
                extended.append(key + shape(req))
    test = [row[2] for row in samples]
    development = select(candidates(folder, Counter(), "development"), 3000)
    base, augmented, stats = training_rows(
        ((vector(feature_extractor.extract(req)), shape(req), int(label == "malicious"))
         for _, _, records in development for label, req in records), set(test))
    folds, original, _ = fit(base, test)
    other, candidate, _ = fit(augmented, extended)
    if folds != other:
        raise ValueError("Training partitions differ")
    reports = {}
    for app in sorted({r[0] for r in samples}):
        idx = [i for i, row in enumerate(samples) if row[0] == app and not row[3]]
        rows = [samples[i] for i in idx]
        old, new = [original[i] for i in idx], [candidate[i] for i in idx]
        extra = [supplemental(a, b) for a, b in zip(old, new, strict=True)]
        reports[app] = dict(rule_misses=len(rows), baseline=summarize(rows, old),
                            supplemental=screen(rows, old, extra, .01),
                            candidate=summarize(rows, new), **screen(rows, old, new, .01))
    return dict(development={**stats, **folds}, extra_features=list(extract({})),
                threshold=engine.ML_REVIEW_THRESHOLD, results=reports)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    args = parser.parse_args()
    with patch.dict("os.environ", WORDPRESS_BLOCKS="0", WOOCOMMERCE_CART_TOKENS="0"):
        print(json.dumps(evaluate(args.folder), indent=2, sort_keys=True))
