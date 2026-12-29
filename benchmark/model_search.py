"""Offline advisory comparison. No models or raw examples are exported."""
import argparse
from collections import Counter
import json
from pathlib import Path
from time import perf_counter

import numpy as np
from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, f1_score
from sklearn.model_selection import GridSearchCV, StratifiedKFold
from sklearn.naive_bayes import GaussianNB
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

from benchmark import portable
from benchmark.calibrate import vector
from core import engine, feature_extractor


def measurements(req):
    base = vector(feature_extractor.extract(req))
    text = req["url"] + " " + req.get("body", "")
    length = max(1, len(text))
    extra = (text.count("%"), text.count("/"), text.count("="), text.count("&"),
             sum(c.isdigit() for c in text) / length, sum(c.isalpha() for c in text) / length,
             len(set(text)) / length, len(text.split()))
    return base, extra


def datasets(folder):
    held, reserved, excluded = [], set(), Counter()
    for app, conflicts, rows in portable.select(portable.candidates(folder, excluded), 1500):
        excluded[app + "_test_conflicts"] += conflicts
        for label, req in rows:
            base, extra = measurements(req)
            reserved.add(base)
            matched = engine.analyze(req, route_policy=(None, "monitor"))["matched_rules"]
            held.append((app, base + extra, int(label == "malicious"), bool(matched)))
    # Use the same rows for both arms. Reserve even coarse feature collisions.
    unique, mixed = {}, set()
    for app, conflicts, rows in portable.select(portable.candidates(folder, excluded, "development"), 2000):
        excluded[app + "_development_conflicts"] += conflicts
        for label, req in rows:
            base, extra = measurements(req)
            if base in reserved:
                excluded["reserved_development_rows"] += 1
            elif unique.setdefault(base, (extra, label))[1] != label:
                mixed.add(base)
    training = [(base + extra, int(label == "malicious"))
                for base, (extra, label) in unique.items() if base not in mixed]
    excluded["mixed_development_vectors"] = len(mixed)
    return training, held, excluded


def candidates():
    linear = LogisticRegression(max_iter=1000, random_state=42)
    yield linear, ({"alpha": [10, 1, .1]} if "alpha" in linear.get_params() else {"C": [.1, 1, 10]})
    yield GaussianNB(), {"var_smoothing": [1e-8, 1e-5]}
    yield DecisionTreeClassifier(random_state=42), {"max_depth": [6, 12]}
    for family in (RandomForestClassifier, ExtraTreesClassifier):
        yield family(n_estimators=64, random_state=42, n_jobs=1), {"max_depth": [8, None]}


def evaluate(folder):
    engine.ML_AVAILABLE = False
    training, held, excluded = datasets(folder)
    x, y = map(np.asarray, zip(*training))
    apps, test, labels, matched = map(np.asarray, zip(*held))
    folds = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    results = []
    for width in (x.shape[1] - 8, x.shape[1]):
        for estimator, params in candidates():
            name = type(estimator).__name__
            pipeline = make_pipeline(StandardScaler(), estimator)
            grid = {name.lower() + "__" + k: v for k, v in params.items()}
            search = GridSearchCV(pipeline, grid, cv=folds, scoring="f1", error_score="raise")
            search.fit(x[:, :width], y)
            started = perf_counter()
            probabilities = search.predict_proba(test[:, :width])[:, 1]
            elapsed = perf_counter() - started
            predicted = probabilities >= .5
            reviews = (probabilities >= engine.ML_REVIEW_THRESHOLD) & ~matched
            breakdown = {}
            for app in sorted(set(apps)):
                mask = apps == app
                breakdown[app] = dict(samples=int(mask.sum()), eligible=int((mask & ~matched).sum()),
                                      positive_reviews=int((mask & reviews & (labels == 1)).sum()),
                                      benign_reviews=int((mask & reviews & (labels == 0)).sum()),
                                      confusion=confusion_matrix(labels[mask], predicted[mask], labels=[0, 1]).tolist())
            results.append(dict(model=name, features=width, settings=search.best_params_,
                                development_f1=round(search.best_score_, 5),
                                test_f1=round(f1_score(labels, predicted), 5),
                                batch_us_per_row=round(elapsed * 1e6 / len(test), 3),
                                applications=breakdown))
    best = max(results, key=lambda result: result["development_f1"])
    return dict(training=len(training), test=len(test), excluded=excluded, candidates=results,
                selected_by_cv=dict(model=best["model"], features=best["features"]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    print(json.dumps(evaluate(parser.parse_args().folder), indent=2, sort_keys=True))
