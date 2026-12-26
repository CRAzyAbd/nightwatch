"""Estimate the WordPress recovery queue on later benign-only requests."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
from unittest.mock import patch

from benchmark import calibrate, public_apps, recovery
from core import engine
from ml.portable import MAX_BYTES


def partition(source):
    previous, later, weights = set(), {}, Counter()
    for stage, label, key in source:
        digest = hashlib.sha256(recovery.text(public_apps.request(key)).encode()).digest()
        if stage == "drift":
            if label != "benign":
                raise ValueError("Expected a benign-only drift window")
            later[digest] = key
            weights[digest] += 1
        else:
            previous.add(digest)
    return [("seen" if k in previous else "unseen", public_apps.request(later[k]), weights[k])
            for k in sorted(later)]


def evaluate(folder, bundle):
    source = ((stage, label, key) for split in ("development", "test")
              for _, stage, label, key in public_apps.sr_rows(folder / "srbh.csv", split))
    groups = partition(source)
    extra = [("drift", "benign", req) for _, req, _ in groups]
    if not extra:
        raise ValueError("No new inputs")
    _, samples, requests, original, _, calibrated = calibrate.paired_scores(folder, bundle, extra=extra)
    reserved = {recovery.text(requests[i]) for i, row in enumerate(samples) if row[0] == "wordpress"}
    training, _ = recovery.development(folder, reserved)
    eligible = [i for i, row in enumerate(samples) if row[0] in ("wordpress", "drift") and not row[3]]
    details, scores = recovery.score(training, [recovery.text(requests[i]) for i in eligible])
    totals = {name: Counter() for name in ("distinct", "records", "unseen")}
    offset = len(samples) - len(groups)
    for name, _, weight in groups:
        totals["distinct"]["sampled"] += 1
        totals["records"]["sampled"] += weight
        totals["unseen"]["sampled"] += int(name == "unseen")
    reference = []
    for i, value in zip(eligible, scores, strict=True):
        old = engine.needs_ml_review(False, original[i])
        candidate = engine.needs_ml_review(False, round(calibrated[i], 4))
        recovered = value >= details["cutoff"]
        if samples[i][0] == "wordpress":
            reference.append((samples[i][1], old, candidate, recovered))
            continue
        group, _, n = groups[i-offset]
        for name, weight in (("distinct", 1), ("records", n), ("unseen", int(group == "unseen"))):
            counts = totals[name]
            counts["eligible"] += weight
            counts["original"] += weight * int(old)
            counts["calibrated"] += weight * int(candidate)
            counts["combined"] += weight * int(candidate or recovered)
            counts["priority"] += weight * int(candidate or (recovered and value >= .5))
    frozen = json.loads((Path(__file__).resolve().parents[1] / "docs/wordpress-recovery.json").read_text())
    if (frozen["bundle_sha256"] != hashlib.sha256(bundle).hexdigest() or
            recovery.compare(reference) != frozen["advisory"]):
        raise ValueError("Earlier paired results changed")
    return totals


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("bundle", type=Path)
    args = parser.parse_args()
    with args.bundle.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    with patch.dict("os.environ", WORDPRESS_BLOCKS="0", WOOCOMMERCE_CART_TOKENS="0"):
        print(json.dumps(evaluate(args.folder, raw), indent=2, sort_keys=True))
