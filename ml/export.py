"""Export fitted in-memory estimators only. Never open serialized Python objects."""
import json
import math
from pathlib import Path
from tempfile import NamedTemporaryFile

from ml.portable import PortableEnsemble, single
from ml.voting import vote


def forest(t, i=0):
    if t.children_left[i] == -1:
        weights = t.value[i, 0]
        return float(weights[1] / weights.sum())
    return [int(t.feature[i]), float(t.threshold[i]),
            forest(t, t.children_left[i]), forest(t, t.children_right[i])]


def light(node):
    if "leaf_value" in node:
        return node["leaf_value"]
    if node["decision_type"] != "<=" or node["missing_type"] == "Zero":
        raise ValueError("Only ordinary numerical splits are supported")
    return [node["split_feature"], node["threshold"], light(node["left_child"]), light(node["right_child"])]


def boosted(node):
    if "leaf" in node:
        return single(node["leaf"])
    children = {child["nodeid"]: child for child in node["children"]}
    return [int(node["split"].removeprefix("f")), single(node["split_condition"]),
            boosted(children[node["yes"]]), boosted(children[node["no"]])]


def export(models, scaler, features, rows, output, *, report=None):
    rf, xgb, lgbm = (models[k] for k in ("RandomForest", "XGBoost", "LightGBM"))
    booster = xgb.get_booster()
    config = json.loads(booster.save_config())["learner"]
    if config["objective"]["name"] != "binary:logistic" or config["gradient_booster"]["name"] != "gbtree":
        raise ValueError("Unsupported XGBoost configuration")
    base = float(config["learner_model_param"]["base_score"].strip("[]"))
    data = dict(format="nightwatch-trees-v1", features=features, report=report,
                mean=scaler.mean_.tolist(), scale=scaler.scale_.tolist(),
                rf=[forest(est.tree_) for est in rf.estimators_],
                xgb=[boosted(json.loads(t)) for t in booster.get_dump(dump_format="json")],
                bias=single(math.log(base / (1 - base))),
                lgbm=[light(t["tree_structure"]) for t in lgbm.booster_.dump_model()["tree_info"]])
    raw = json.dumps(data, allow_nan=False, separators=(",", ":")).encode()
    candidate = PortableEnsemble(raw)
    scaled = scaler.transform(rows)
    reference = {name: model.predict_proba(scaled)[:, 1] for name, model in models.items()}
    maximum = 0
    for i, row in enumerate(rows):
        native = {name: float(v[i]) for name, v in reference.items()}
        served = candidate.probabilities(row)
        maximum = max(maximum, *(abs(native[k] - served[k]) for k in native))
        expected, actual = vote(native), vote(served)
        if (maximum > 1e-5 or expected["votes"] != actual["votes"] or
                expected["label"] != actual["label"] or
                expected["attack_probability"] != actual["attack_probability"]):
            raise ValueError(f"Portable score mismatch at row {i}, maximum error {maximum}")
    output = Path(output)
    with NamedTemporaryFile(dir=output.parent, delete=False) as tmp:
        tmp.write(raw)
    Path(tmp.name).replace(output)
    print(f"Verified {len(rows)} rows across three models, maximum error {maximum:.3g}")
