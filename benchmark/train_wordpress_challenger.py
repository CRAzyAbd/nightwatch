"""Train an offline advisory model for the NW-SQL-004 block queue."""
import argparse
from collections import Counter
import json
from pathlib import Path

from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler

from benchmark.attribution import wordpress
from benchmark.flag_replay import policies
from benchmark.public_apps import request
from benchmark.wordpress_sql_features import FEATURES, vector
from benchmark.wordpress_sql_challenger import probability
from core import engine


def examples(folder, split):
    routes, rows = wordpress(folder, split)
    _, policy = policies(routes, assets=True)
    for (label, key), count in rows.items():
        req = request(key)
        decision = engine.analyze(req, route_policy=(policy, "known_routes"))
        blockers = {row["id"] for row in decision["matched_rules"]
                    if engine.SEVERITY_SCORE[row["severity"]] >= engine.BLOCK_THRESHOLD}
        if "NW-SQL-004" in blockers:
            yield label, tuple(vector(req)), count, len(blockers) == 1


def train(folder, fixture):
    observations = json.loads(fixture.read_text())["sql_validation"]["observations"]
    pairs = {(label, values) for label, values, _, _ in examples(folder, "development")}
    fixture_vectors = [tuple(row["features"]) for row in observations
                       if row["action"] in ("sql_search", "sql_title")]
    if len(fixture_vectors) != 6:
        raise ValueError("Expected six verified fixture actions")
    pairs.update(("benign", values) for values in fixture_vectors)
    # Conflicting vectors cannot supervise a deterministic classifier.
    clean = sorted((label, values) for label, values in pairs
                   if ("benign" if label == "malicious" else "malicious", values) not in pairs)
    labels, values = zip(*clean)
    scaler = StandardScaler().fit(values)
    estimator = LogisticRegression(class_weight="balanced", max_iter=1000, random_state=0)
    estimator.fit(scaler.transform(values), [label == "malicious" for label in labels])
    model = dict(features=list(FEATURES), mean=scaler.mean_.tolist(), scale=scaler.scale_.tolist(),
                 weights=estimator.coef_[0].tolist(), intercept=float(estimator.intercept_[0]))
    # Cap low-risk reviews and protect even conflicting positive development vectors.
    model["review_below"] = min(.10, min(probability(model, v) for label, v in pairs if label == "malicious"))
    reference = estimator.predict_proba(scaler.transform(values))[:, 1]
    if max(abs(probability(model, v) - p) for v, p in zip(values, reference)) > 1e-10:
        raise RuntimeError("Exported model disagrees with training implementation")
    model["training"] = dict(unique_vectors=dict(Counter(labels)), excluded_label_vector_pairs=len(pairs)-len(clean),
                             fixture_actions=len(fixture_vectors), public_day=18)
    return model


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("fixture", type=Path)
    args = parser.parse_args()
    engine.ML_AVAILABLE = engine.DRIFT_AVAILABLE = False
    print(json.dumps(train(args.folder, args.fixture), indent=2, sort_keys=True))
