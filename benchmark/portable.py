"""Offline, paired rule and numeric-ensemble decisions on public test splits."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
from unittest.mock import patch

from benchmark.precision import Paired
from benchmark import public_apps, waf_data
from core import engine
from ml.portable import PortableEnsemble, MAX_BYTES


def candidates(folder, excluded, split="test"):
    if split not in ("development", "test"):
        raise ValueError("Unexpected partition")
    for dataset in (public_apps.lab_rows(folder / "testbed_corpus.tar.gz", split),
                    public_apps.sr_rows(folder / "srbh.csv", split)):
        for app, stage, label, key in dataset:
            if stage == "score":
                yield app, label, public_apps.request(key)
    for _, label, req in waf_data.rows(folder / "waf-v2", "eval" if split == "development" else "test", excluded):
        yield "waf-v2", label, req


def select(records, limit):
    # Do not let repeated traffic or conflicting labels dominate the comparison.
    groups = defaultdict(dict)
    for app, label, req in records:
        key = hashlib.sha256(json.dumps(req, sort_keys=True).encode()).digest()
        groups[app, label][key] = req
    for app in sorted({app for app, _ in groups}):
        good, bad = groups[app, "benign"], groups[app, "malicious"]
        conflicts = good.keys() & bad.keys()
        selected = [(label, group[k]) for label, group in (("benign", good), ("malicious", bad))
                    for k in sorted(group.keys() - conflicts)[:limit]]
        yield app, len(conflicts), selected


def compare(records, model):
    pair, reviews = Paired(), Counter()
    with patch.multiple(engine, DRIFT_AVAILABLE=False, _ensemble=model, ML_AVAILABLE=False):
        for label, req in records:
            engine.ML_AVAILABLE = False
            old = engine.analyze(req, route_policy=(None, "monitor"))
            engine.ML_AVAILABLE = True
            new = engine.analyze(req, route_policy=(None, "monitor"))
            if new["scoring_mode"] != "hybrid":
                raise RuntimeError("Inference fallback during comparison")
            pair.add(label, old["verdict"], new["verdict"])
            if new["ml_review"]:
                reviews[label] += 1
    summary = pair.report()
    benign = summary["candidate"]["counts"]["benign"]
    return dict(summary, model_reviews=dict(reviews), benign_review_rate=reviews["benign"] / benign)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("bundle", type=Path)
    args = parser.parse_args()
    with args.bundle.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    model = PortableEnsemble(raw)
    excluded, results = Counter(), {}
    limit = 2000
    with patch.dict("os.environ", WORDPRESS_BLOCKS="0", WOOCOMMERCE_CART_TOKENS="0"):
        for app, conflicts, records in select(candidates(args.folder, excluded), limit):
            results[app] = dict(compare(records, model), conflicting_inputs=conflicts, samples=len(records))
    print(json.dumps(dict(bundle_sha256=hashlib.sha256(raw).hexdigest(), limit_per_class=limit,
                          waf_excluded=excluded, applications=results), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
