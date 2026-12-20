"""Reproducible, offline-only comparison. Only aggregate statistics leave memory."""
import argparse
from collections import Counter
import json
from pathlib import Path
import random
from time import perf_counter_ns

import numpy as np

from benchmark.corpora import csic, nasa, verified
from core import engine
from core.feature_extractor import extract


def measure(examples, *, route_policy=(None, "monitor")):
    durations, counts = [], Counter()
    for req, label in examples:
        start = perf_counter_ns()
        result = engine.analyze(req, route_policy=route_policy)
        durations.append((perf_counter_ns() - start) / 1e6)
        if engine.ML_AVAILABLE and result["scoring_mode"] != "hybrid":
            raise RuntimeError("Prediction failed during evaluation")
        blocked = result["blocked"]
        counts[result["verdict"]] += 1
        counts["review"] += int(result["ml_review"])
        if label is not None and result["ml_review"]:
            counts["review_normal" if label == 0 else "review_anomalous"] += 1
        if label is not None:
            counts[("tp" if label else "fp") if blocked else ("fn" if label else "tn")] += 1
    out = {"samples": len(examples), "counts": dict(counts),
           "engine_ms": {f"p{q}": round(float(np.percentile(durations, q)), 3) for q in (50, 95, 99)}}
    if examples[0][1] is not None:
        tp, fp, fn, tn = (counts[k] for k in ("tp", "fp", "fn", "tn"))
        out.update(precision=round(tp / (tp + fp), 4) if tp + fp else None,
                   recall=round(tp / (tp + fn), 4), false_positive_rate=round(fp / (fp + tn), 4))
    return out


def vector(req):
    return tuple(extract(req).values())


def fit_candidate(folder, other_anomalies, held_out):
    """Fit a research candidate in memory only. Exclude identical test vectors."""
    from ml.models import NightWatchEnsemble
    from ml.trainer import build_models, load_data
    from sklearn.preprocessing import StandardScaler

    x, y, names = load_data()
    if names != list(extract({})):
        raise RuntimeError("Feature schema mismatch")
    rows = [(tuple(row), label) for row, label in zip(x, y)]
    for pool, label in [(csic(verified(folder, "normalTrafficTraining.txt")), 0),
                        (other_anomalies, 1)]:
        rows.extend((vector(req), label) for req in pool)
    rows = [(row, label) for row, label in rows if row not in held_out]
    # The generator repeats many identical normal rows. After removing
    # overlap, downsample the majority label before fitting any estimator.
    rng = random.Random(17)
    groups = [[r for r in rows if r[1] == label] for label in (0, 1)]
    size = min(map(len, groups))
    if not size:
        raise ValueError("No disjoint training examples for one class")
    rows = [r for group in groups for r in rng.sample(group, size)]
    rng.shuffle(rows)
    data, labels = zip(*rows)
    model = NightWatchEnsemble()
    model.feature_names = names
    model.scaler = StandardScaler()
    matrix = model.scaler.fit_transform(data)
    models = build_models()
    for item in models.values():
        item.set_params(n_jobs=2)
        item.fit(matrix, labels)
        item.set_params(n_jobs=1)
    model.rf, model.xgb, model.lgbm = (models[name] for name in ("RandomForest", "XGBoost", "LightGBM"))
    model.loaded = True
    return model, len(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--count", type=int, default=1000, help="examples per class and trace")
    parser.add_argument("--candidate", action="store_true")
    parser.add_argument("--split", choices=("development", "validation", "test"), default="test")
    args = parser.parse_args()
    if not 1 <= args.count <= 8000:
        parser.error("Choose 1 to 8000 samples per class")
    rng = random.Random(42)
    normal = list(csic(verified(args.folder, "normalTrafficTest.txt")))
    anomalous = list(csic(verified(args.folder, "anomalousTrafficTest.txt")))
    if (len(normal), len(anomalous)) != (36000, 25065):
        raise ValueError("Unexpected CSIC record counts")
    rng.shuffle(anomalous)
    index = ("development", "validation", "test").index(args.split)
    start = index * args.count
    rows = rng.sample(normal, args.count)
    for _ in range(index):
        used = {id(r) for r in rows}
        normal = [r for r in normal if id(r) not in used]
        rows = rng.sample(normal, args.count)
    labelled = [(r, 0) for r in rows]
    labelled.extend((r, 1) for r in anomalous[start:start + args.count])
    rng.shuffle(labelled)
    trace = [(r, None) for r in nasa(verified(args.folder, "aug.gz"), args.count)]
    original = engine._ensemble
    modes = [("rules", None)]
    if engine.ML_AVAILABLE:
        modes.append(("bundled", original))
    report = {"split": args.split}
    if args.candidate:
        excluded = {vector(req) for req, _ in labelled + trace}
        candidate, n = fit_candidate(args.folder, anomalous[3 * args.count:], excluded)
        modes.append(("candidate", candidate))
        report["candidate_training_rows"] = n
    for name, model in modes:
        engine._ensemble, engine.ML_AVAILABLE = model, model is not None
        engine.DRIFT_AVAILABLE = False
        for _ in range(10):
            engine.analyze({"url": "/"})
        report[name] = {"csic": measure(labelled), "nasa": measure(trace)}
        print(name, "complete", flush=True)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
