"""Fit a second-stage review priority cutoff using development scores only."""
import argparse
import json
from pathlib import Path

import numpy as np
from sklearn.ensemble import ExtraTreesClassifier
from sklearn.model_selection import StratifiedKFold, cross_val_predict
from sklearn.neighbors import KNeighborsClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from benchmark.model_search import datasets
from benchmark.metrics import interval
from benchmark.priority import BUDGET, choose, stats
from core import engine


def labelled(scores, labels):
    return [("malicious" if y else "benign", round(float(p), 4))
            for p, y in zip(scores, labels, strict=True)]


def screen(report):
    bounds = report["benign"]["priority_wilson95"]
    reasons = []
    if not bounds or bounds[1] > BUDGET:
        reasons.append("benign_review_budget")
    if report["malicious"]["remaining"]:
        reasons.append("positive_reviews_deferred")
    if not report["malicious"]["priority"]:
        reasons.append("no_positive_priority")
    if not report["benign"]["remaining"]:
        reasons.append("no_benign_reduction")
    return reasons


def evaluate(folder):
    engine.ML_AVAILABLE = False
    training, held, _ = datasets(folder)
    x, y = map(np.asarray, zip(*training))
    apps, test, labels, matched = map(np.asarray, zip(*held))
    model = make_pipeline(StandardScaler(), ExtraTreesClassifier(n_estimators=64, random_state=42, n_jobs=1))
    folds = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    development = cross_val_predict(model, x, y, cv=folds, method="predict_proba")[:, 1]
    rows = labelled(development, y)
    threshold, reason = choose(rows)
    model.fit(x, y)
    scores = model.predict_proba(test)[:, 1]
    # Rank an existing alert lower only with unanimous local evidence for normal traffic.
    neighbors = make_pipeline(StandardScaler(), KNeighborsClassifier(n_neighbors=15, algorithm="kd_tree"))
    neighbors.fit(x, y)
    supported = neighbors.predict_proba(test)[:, 1] > 0
    results = {}
    for app in sorted(set(apps)):
        mask = (apps == app) & ~matched
        report = stats(labelled(scores[mask], labels[mask]), threshold)
        # Use a separate priority list. Keep every original advisory available.
        consensus = stats(labelled(scores[mask], labels[mask]), engine.ML_REVIEW_THRESHOLD)
        for kind, target in (("benign", 0), ("malicious", 1)):
            count = int((mask & (labels == target) & ~supported & (scores >= engine.ML_REVIEW_THRESHOLD)).sum())
            consensus[kind]["remaining"] = count
            consensus[kind]["priority"] -= count
            consensus[kind]["priority_wilson95"] = interval(consensus[kind]["priority"], consensus[kind]["rule_misses"])
        results[app] = dict(cutoff=dict(report, holds=screen(report)),
                            neighbors=dict(consensus, holds=screen(consensus)))
    return dict(training=len(y), test=len(labels), threshold=threshold, hold=reason,
                development=stats(rows, threshold), applications=results)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    print(json.dumps(evaluate(parser.parse_args().folder), indent=2, sort_keys=True))
