"""Bounded data-only inference for NIGHTWATCH's binary, numerical tree models."""
from itertools import groupby
import hashlib
import os
import json
import math
from pathlib import Path
from struct import Struct

from core.feature_extractor import extract
from ml.voting import vote

BUNDLE = Path("/bundle/ensemble.json")
FEATURES = list(extract({}))
MAX_BYTES = 8 * 1024 * 1024
FLOAT = Struct("f")
VECTOR = Struct(f"{len(FEATURES)}f")


def single(value):
    return FLOAT.unpack(FLOAT.pack(value))[0]


def number(value):
    if type(value) not in (float, int) or not math.isfinite(value) or abs(value) > 1e30:
        raise ValueError("Invalid numeric parameter")
    return float(value)


def tree(node, forest=False, depth=0):
    # Each split contains its children directly. There are no node IDs or cycles.
    if type(node) is not list:
        value = number(node)
        if forest and not 0 <= value <= 1:
            raise ValueError("Invalid class probability")
        return value
    if len(node) != 4 or depth >= 16:
        raise ValueError("Invalid tree shape")
    index, threshold, left, right = node
    if type(index) is not int or not 0 <= index < len(FEATURES):
        raise ValueError("Invalid feature")
    return index, number(threshold), tree(left, forest, depth + 1), tree(right, forest, depth + 1)


def leaf(node, values, strict=False):
    while type(node) is tuple:
        index, threshold, left, right = node
        value = values[index]
        go_left = value < threshold if strict else value <= threshold
        node = left if go_left else right
    return node


def splits(node):
    if type(node) is tuple:
        index, threshold, left, right = node
        return index, threshold, splits(left), splits(right)
    return None


def ordered_leaves(nodes):
    # Adjacent trees with the same splits take the same path for every input.
    # Retain each contribution in order for XGBoost's float32 accumulation.
    first = nodes[0]
    if type(first) is not tuple:
        return nodes
    return (first[0], first[1], ordered_leaves([t[2] for t in nodes]),
            ordered_leaves([t[3] for t in nodes]))


def sigmoid(score):
    return 1 / (1 + math.exp(-max(-700, score)))


class PortableEnsemble:
    loaded = True

    def __init__(self, raw):
        if len(raw) > MAX_BYTES:
            raise ValueError("Oversize model")
        bundle = json.loads(raw)
        if bundle["format"] != "nightwatch-trees-v1" or bundle["features"] != FEATURES:
            raise ValueError("Incompatible model or feature order")
        self.mean, self.scale = [[number(x) for x in bundle[k]] for k in ("mean", "scale")]
        if len(self.mean) != len(FEATURES) or len(self.scale) != len(FEATURES) or min(self.scale) < 1e-30:
            raise ValueError("Invalid scaler")
        self.report = bundle.get("report")
        if self.report is not None:
            report = self.report
            if report["feature_names"] != FEATURES:
                raise ValueError("Inconsistent report features")
            for name in ("training_rows", "test_rows", "baseline_prob_mean", "baseline_prob_std"):
                number(report[name])
            for model in ("RandomForest", "LightGBM", "XGBoost"):
                for metric in ("f1", "precision", "recall", "roc_auc"):
                    if not 0 <= number(report["models"][model][metric]) <= 1:
                        raise ValueError("Invalid model metric")
        self.bias = number(bundle["bias"])
        for key in ("rf", "xgb", "lgbm"):
            trees = bundle[key]
            if type(trees) is not list or not 1 <= len(trees) <= 200:
                raise ValueError("Invalid tree count")
            setattr(self, key, [tree(t, key == "rf") for t in trees])

        self._runs = [ordered_leaves(list(group)) for _, group in groupby(self.xgb, splits)]

    def probabilities(self, row):
        scaled = [(x - m) / s for x, m, s in zip(row, self.mean, self.scale, strict=True)]
        vector = VECTOR.unpack(VECTOR.pack(*scaled))
        forest = sum(leaf(t, vector) for t in self.rf) / len(self.rf)
        margin = self.bias
        pack, unpack = FLOAT.pack, FLOAT.unpack
        for run in self._runs:
            for increment in leaf(run, vector, strict=True):
                margin = unpack(pack(margin + increment))[0]
        return {"RandomForest": forest, "XGBoost": sigmoid(margin),
                "LightGBM": sigmoid(sum(leaf(t, scaled) for t in self.lgbm))}

    def predict(self, features):
        return vote(self.probabilities([features[k] for k in FEATURES]))


def get_ensemble():
    digest = os.getenv("ML_BUNDLE_SHA256", "")
    try:
        with BUNDLE.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
    except FileNotFoundError:
        if digest or os.getenv("REQUIRE_ML") == "1" or (BUNDLE.parent / "rf.joblib").exists():
            raise RuntimeError("Missing portable ensemble. Run the offline trainer.")
        return None
    if digest and hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("Unexpected model digest")
    return PortableEnsemble(raw)
