"""Train from the bundled synthetic samples in a disposable, offline container."""
import csv
from pathlib import Path

import numpy as np
from sklearn.model_selection import train_test_split

from ml.dataset_builder import build_dataset
from ml.export import export
from ml.portable import FEATURES
from ml.trainer import build_models, train_and_evaluate
from ml.voting import WEIGHTS


def main():
    with open(build_dataset(), newline="") as stream:
        rows = list(csv.DictReader(stream))
    x = np.array([[float(r[name]) for name in FEATURES] for r in rows])
    y = np.array([int(r["label"]) for r in rows])
    split = train_test_split(x, y, test_size=0.2, random_state=42, stratify=y)
    models = build_models()
    results, scaler = train_and_evaluate(*split, models)
    probabilities = sum(results[name]["y_prob"] * weight for name, weight in WEIGHTS.items())
    report = dict(feature_names=FEATURES, training_rows=len(split[0]), test_rows=len(split[1]),
                  baseline_prob_mean=float(np.mean(probabilities)),
                  baseline_prob_std=float(np.std(probabilities)))
    report["models"] = {
        name: {k: float(metrics[k]) for k in ("f1", "precision", "recall", "roc_auc")}
        for name, metrics in results.items()
    }
    export(models, scaler, FEATURES, x, Path("/bundle/ensemble.json"), report=report)


if __name__ == "__main__":
    main()
