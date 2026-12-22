"""Offline paired WAF Data v2 evaluation. Never send, export or print requests."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
from urllib.parse import urlsplit

from benchmark.draft_profile import screen
from benchmark.precision import Paired
from benchmark.public_apps import verified
from core import engine, profile

FILES = {
    "heldout": "8a9fb198761f9646cf346e465387a5da1ec26fe1057c69879e265f2b1980095b",
    "eval": "911faa18eae10ce81b25e92ac947aed39eeb697ef6137c67700270143780c47f",
    "test": "5ca60150e6ee9f5140d2d86e70f183123c10eb55966b915a7817b78a84073a33",
}
LABELS = {"normal": "benign", "anomalous": "malicious"}


def parse(row):
    target = row["url"]
    if not target.startswith("/"):
        parts = urlsplit(target)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            raise ValueError("Unsupported request target")
        target = (parts.path or "/") + ("?" + parts.query if parts.query else "")
    headers = {}
    for line in (row["headers"] or "").splitlines():
        if line:
            key, sep, value = line.partition(":")
            if not sep or not key.strip():
                raise ValueError("Malformed header")
            headers.setdefault(key.strip().lower(), []).append(value.strip())
    return dict(method=row["method"].upper(), url=target, body=row["body"] or "",
                headers={k: ", ".join(v) for k, v in headers.items()})


def rows(folder, split, excluded):
    import pyarrow.parquet as pq
    source = verified(folder / (split + ".parquet"), FILES[split])
    for batch in pq.ParquetFile(source).iter_batches(4096):
        for row in batch.to_pylist():
            label = LABELS[row["label"]]
            if sum(len(v or "") for v in row.values()) > 16384:
                excluded[label + "_oversize"] += 1
                continue
            try:
                req = parse(row)
                profile.fields(req)
            except (ValueError, AttributeError):
                excluded[label] += 1
                continue
            key = hashlib.sha256(json.dumps(req, sort_keys=True).encode()).digest()
            yield key, label, req


def fit(folder):
    fitted, anomalous, excluded = {}, set(), Counter()
    for key, label, req in rows(folder, "eval", excluded):
        if label == "benign":
            fitted[key] = req
        else:
            anomalous.add(key)
    known = set(fitted) | anomalous
    training, checking = [], []
    for key, req in fitted.items():
        if key not in anomalous:
            (checking if key[0] < 51 else training).append(req)
    routes = screen(training, checking)
    if not routes:
        raise ValueError("No routes met the development screen")
    return known, routes, dict(training=len(training), validation=len(checking), excluded=excluded,
                               conflicts=len(anomalous.intersection(fitted)), routes=len(routes))


def evaluate(folder, split, known, routes):
    full, distinct = Paired(), Paired()
    excluded, counts, scores = Counter(), Counter(), {}
    for key, label, req in rows(folder, split, excluded):
        if key not in scores:
            old = engine.analyze(req, route_policy=(None, "monitor"))["verdict"]
            reason = profile.deviation(routes, req)
            new = old
            if reason and old != "BLOCK":
                new = "BLOCK" if profile.enforces("known_routes", reason) else "MONITOR"
            scores[key] = (old, new)
        counts[key, label] += 1
    conflicts = overlaps = 0
    for (key, label), n in counts.items():
        full.add(label, *scores[key], n)
        both = (key, "benign") in counts and (key, "malicious") in counts
        if both and label == "benign":
            conflicts += 1
        if key in known:
            overlaps += n
        elif not both:
            distinct.add(label, *scores[key])
    return dict(excluded=excluded, overlap_rows=overlaps, conflicting_inputs=conflicts,
                scored=sum(counts.values()), all_rows=full.report(), distinct_unseen=distinct.report())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    engine.ML_AVAILABLE = engine.DRIFT_AVAILABLE = False
    known, routes, development = fit(args.directory)
    report = dict(development=development)
    for split in ("test", "heldout"):
        report[split] = evaluate(args.directory, split, known, routes)
    # Use the dataset's terms throughout the exported aggregate.
    print(json.dumps(report, indent=2, sort_keys=True).replace("malicious", "anomalous").replace("benign", "normal"))


if __name__ == "__main__":
    main()
