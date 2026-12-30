"""Exercise a bounded numeric prediction cache in isolated CPU workers."""
import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime
from hashlib import sha256
from itertools import islice
import json
from multiprocessing import get_context
import os
from pathlib import Path
from time import perf_counter_ns
from unittest.mock import patch

from benchmark.public_apps import lab_rows, request, sr_rows
from benchmark.scoring_trial import TrialModel
from core import engine
from ml.drift_detector import DriftDetector
from ml.portable import MAX_BYTES, PortableEnsemble


def ordered(folder):
    for app in ("crapi", "vampi"):
        rows = [(datetime.fromisoformat(stamp), key)
                for name, stage, _, (stamp, key) in lab_rows(
                    folder / "testbed_corpus.tar.gz", "test", timed=True)
                if name == app and stage == "score"]
        yield app, [request(key) for _, key in sorted(rows, key=lambda row: row[0])]
    rows = (item for _, stage, _, item in sr_rows(folder / "srbh.csv", "test", with_context=True)
            if stage == "score")
    sample = sorted(islice(rows, 4000), key=lambda row: row[0])
    yield "wordpress", [request(key) for _, _, key in sample]


def exercise(model, requests, cache):
    detector = DriftDetector()
    outcomes = []
    elapsed = []
    with patch.multiple(engine, ML_AVAILABLE=True, _ensemble=cache or model,
                        DRIFT_AVAILABLE=True, _drift_detector=detector):
        for req in requests:
            start = perf_counter_ns()
            row = engine.analyze(req, route_policy=(None, "monitor"))
            elapsed.append(perf_counter_ns() - start)
            if row["scoring_mode"] != "hybrid":
                raise RuntimeError("Prediction failed")
            outcomes.append((row["verdict"], row["matched_rules"], row["ml_review"],
                             row["risk_score"], row["ml_result"]))
    if detector.total_recorded != len(requests):
        raise RuntimeError("Drift sample count changed")
    return (outcomes, list(detector.window)), elapsed


def worker(data, partitions, index, barrier):
    model = PortableEnsemble(data)
    barrier.wait(timeout=45)
    results = {}
    for name, requests in partitions.items():
        cache = TrialModel(model, True)
        if cache.predict_row.cache_info().currsize:
            raise RuntimeError("Unexpected cross-application cache state")
        times = {}
        reference = None
        for mode in (("full", "cached") if index % 2 else ("cached", "full")):
            observed, times[mode] = exercise(model, requests, cache if mode == "cached" else None)
            if reference is not None and observed != reference:
                raise RuntimeError("Decision or drift window changed")
            reference = observed
        info = cache.predict_row.cache_info()
        if info.hits + info.misses != len(requests) or info.currsize > 256:
            raise RuntimeError("Cache accounting failed")
        results[name] = dict(hits=info.hits, misses=info.misses, entries=info.currsize, times=times)
    return os.getpid(), results


def run(folder, data, workers):
    queues = [dict() for _ in range(workers)]
    for app, requests in ordered(folder):
        for index, queue in enumerate(queues):
            queue[app] = requests[index::workers]
    ctx = get_context("spawn")
    with ctx.Manager() as manager, ProcessPoolExecutor(workers, mp_context=ctx) as pool:
        barrier = manager.Barrier(workers)
        tasks = [pool.submit(worker, data, queue, i, barrier) for i, queue in enumerate(queues)]
        rows = dict(task.result() for task in tasks)
    if len(rows) != workers:
        raise RuntimeError("Missing concurrent worker")
    report = {}
    for app in queues[0]:
        counts = Counter()
        samples = {"full": [], "cached": []}
        for row in rows.values():
            stats = row[app]
            counts.update(hits=stats["hits"], misses=stats["misses"],
                          evictions=stats["misses"] - stats["entries"])
            for mode in samples:
                samples[mode].extend(stats["times"][mode])
        timings = {}
        for mode, values in samples.items():
            values.sort()
            timings[mode] = {f"p{p}_us": values[(p * len(values) - 1) // 100] / 1000 for p in (50, 95)}
        report[app] = dict(counts, checked=len(samples["full"]), timings=timings)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("bundle", type=Path)
    args = parser.parse_args()
    with args.bundle.open("rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    print(json.dumps(dict(bundle=sha256(data).hexdigest(),
                          workers={n: run(args.folder, data, n) for n in (1, 4)}), indent=2))
