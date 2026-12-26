"""Paired wall-clock timings for portable scoring in independent CPU workers."""
import argparse
from concurrent.futures import ProcessPoolExecutor
import hashlib
import json
from math import ceil
from multiprocessing import get_context
from pathlib import Path
from time import perf_counter_ns
from urllib.parse import urlencode

from benchmark.wordpress_shadow import visitors
from core.feature_extractor import extract
from ml.portable import FEATURES, MAX_BYTES, PortableEnsemble, leaf, sigmoid, single


def reference(model, row):
    scaled = [(x - m) / s for x, m, s in zip(row, model.mean, model.scale, strict=True)]
    vector = [single(x) for x in scaled]
    forest = sum(leaf(t, vector) for t in model.rf) / len(model.rf)
    margin = model.bias
    for t in model.xgb:
        margin = single(margin + leaf(t, vector, strict=True))
    return {"RandomForest": forest, "XGBoost": sigmoid(margin),
            "LightGBM": sigmoid(sum(leaf(t, scaled) for t in model.lgbm))}


def worker(bundle, rounds, offset):
    with bundle.open("rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    model = PortableEnsemble(data)
    rows = []
    for _, url, form in visitors():
        req = dict(method="POST" if form else "GET", url=url)
        if form:
            req.update(body=urlencode(form), headers={"Content-Type": "application/x-www-form-urlencoded"})
        features = extract(req)
        rows.append([features[k] for k in FEATURES])
    samples = {"reference": [], "candidate": []}
    for iteration in range(rounds + 2):
        order = list(samples)
        if (iteration + offset) % 2:
            order.reverse()
        for row in rows:
            results = {}
            for key in order:
                score = reference if key == "reference" else PortableEnsemble.probabilities
                start = perf_counter_ns()
                result = score(model, row)
                elapsed = perf_counter_ns() - start
                if iteration >= 2:
                    samples[key].append(elapsed)
                results[key] = result
            if results["reference"] != results["candidate"]:
                raise ValueError("Model probability mismatch")
    return hashlib.sha256(data).hexdigest(), samples


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--workers", type=int, choices=range(1, 17), default=6)
    parser.add_argument("--rounds", type=int, default=100)
    args = parser.parse_args()
    if not 1 <= args.rounds <= 1000:
        parser.error("Choose 1 to 1000 rounds")
    with ProcessPoolExecutor(args.workers, mp_context=get_context("spawn")) as pool:
        jobs = [pool.submit(worker, args.bundle, args.rounds, i) for i in range(args.workers)]
        reports = [job.result() for job in jobs]
    digest, = {entry[0] for entry in reports}
    summary = dict(workers=args.workers, rounds=args.rounds, bundle_sha256=digest)
    for key in ("reference", "candidate"):
        times = sorted(t for _, samples in reports for t in samples[key])
        summary[key] = {"samples": len(times), **{
            f"p{p}_us": times[ceil(p * len(times) / 100) - 1] / 1000 for p in (50, 95, 99)}}
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
