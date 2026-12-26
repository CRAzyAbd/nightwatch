"""Offline recovery of advisory signals on the pinned WordPress sample."""
import argparse
from collections import Counter
import json
from pathlib import Path
from unittest.mock import patch

from benchmark import calibrate, portable, public_apps
from core import engine
from ml.portable import MAX_BYTES


def text(req):
    return json.dumps(req, sort_keys=True, ensure_ascii=False)


def development(folder, reserved):
    rows = public_apps.sr_rows(folder / "srbh.csv", "development")
    candidates = ((app, label, public_apps.request(key))
                  for app, stage, label, key in rows if stage == "score")
    (_, conflicts, records), = portable.select(candidates, 6000)
    unique = [(text(req), int(label == "malicious")) for label, req in records if text(req) not in reserved]
    return unique, dict(conflicting_inputs=conflicts, overlap_removed=len(records) - len(unique))


def score(rows, inputs):
    from sklearn.feature_extraction.text import HashingVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.model_selection import train_test_split

    training, calibration = train_test_split(rows, test_size=.25, random_state=42,
                                             stratify=[y for _, y in rows])
    encoder = HashingVectorizer(analyzer="char", ngram_range=(3, 5), n_features=2**18,
                                lowercase=False, alternate_sign=False)
    matrix = encoder.transform(x for x, _ in training)
    model = LogisticRegression(class_weight="balanced", C=10, max_iter=500, random_state=42)
    model.fit(matrix, [y for _, y in training])
    validation = model.predict_proba(encoder.transform(x for x, _ in calibration))[:, 1]
    # Review every development positive, including ties at the cutoff.
    cutoff = min(float(p) for p, (_, y) in zip(validation, calibration, strict=True) if y)
    return dict(training=len(training), calibration=len(calibration), cutoff=cutoff), (
        model.predict_proba(encoder.transform(inputs))[:, 1].tolist())


def compare(decisions):
    counts = Counter()
    for positive, original, calibrated, extra in decisions:
        kind = "positive" if positive else "benign"
        counts["eligible_" + kind] += 1
        for name, enabled in (("original", original), ("calibrated", calibrated),
                              ("combined", calibrated or extra)):
            counts[name + "_" + kind] += int(enabled)
        counts["added_" + kind] += int(extra and not calibrated)
        counts["lost_vs_original_" + kind] += int(original and not (calibrated or extra))
        counts["recovered_" + kind] += int(original and not calibrated and extra)
    return dict(counts)


def evaluate(folder, bundle):
    metadata, samples, requests, baseline, _, calibrated = calibrate.paired_scores(folder, bundle)
    ids = [i for i, row in enumerate(samples) if row[0] == "wordpress"]
    reserved = {text(requests[i]) for i in ids}
    eligible = [i for i in ids if not samples[i][3]]
    rows, exclusions = development(folder, reserved)
    details, scores = score(rows, [text(requests[i]) for i in eligible])
    def at(cutoff):
        return compare((samples[i][1], engine.needs_ml_review(False, baseline[i]),
                        engine.needs_ml_review(False, round(calibrated[i], 4)), value >= cutoff)
                       for i, value in zip(eligible, scores, strict=True))

    # Priority is a subset of all retained signals, never a separate block decision.
    priority = max(.5, details["cutoff"])
    changes = at(details["cutoff"])
    return dict(bundle_sha256=metadata["bundle_sha256"], development={**details, **exclusions},
                test_inputs=len(ids), test_conflicts=metadata["test_conflicts"]["wordpress"],
                advisory=changes, priority=at(priority), priority_cutoff=priority)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("bundle", type=Path)
    args = parser.parse_args()
    with args.bundle.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    with patch.dict("os.environ", WORDPRESS_BLOCKS="0", WOOCOMMERCE_CART_TOKENS="0"):
        print(json.dumps(evaluate(args.folder, raw), indent=2, sort_keys=True))
