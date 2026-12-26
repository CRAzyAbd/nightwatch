"""Compare labelled applications offline. No examples, IPs or raw paths in the report."""
import argparse
from collections import Counter, defaultdict
import csv
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import tarfile

from benchmark.metrics import Decisions, assess, interval
from core import engine, profile

SR = "9c73c90ce6564ae48b14f7179cd864d037a6a130ef69c68c1626ec5d7ce4a910"
LAB = "9126e43da413bee16cb543a8d0b9187819d312303f83c83e57d8bda3b1ecfd86"
BUDGETS = (.01, .50)


def verified(path, digest):
    with path.open("rb") as handle:
        if hashlib.file_digest(handle, "sha256").hexdigest() != digest:
            raise ValueError("Archive does not match published benchmark version")
    return path


def request(key):
    method, url, body, mime = key
    return {"method": method, "url": url, "body": body,
            "headers": {"Content-Type": mime} if mime else {}}


def sr_rows(path, split, *, with_context=False):
    """July 17 benign training, July 18 development, July 19 test, July 20–29 drift."""
    with verified(path, SR).open(newline="", encoding="utf8", errors="replace") as stream:
        reader = csv.reader(stream)
        header = next(reader)
        if len(header) != 38 or header[24] != "000 - Normal":
            raise ValueError("Unexpected SR-BH schema")
        for row in reader:
            if len(row) != 38 or row[24] not in ("0", "1"):
                raise ValueError("Malformed SR-BH row")
            if not row[6].startswith("/") or row[0][2:11] != "/Jul/2020":
                continue
            day = int(row[0][:2])
            label = "benign" if row[24] == "1" else "malicious"
            if day == 17 and label == "benign":
                stage = "fit"
            elif (day == 18 and split == "development") or (day == 19 and split == "test"):
                stage = "score"
            elif 20 <= day <= 29 and split == "test":
                stage = "drift"
            else:
                continue
            key = row[5], row[6], row[19], row[13]
            yield "wordpress", stage, label, (row[0], row[1], key) if with_context else key


def lab_partition(ordered, label, split, *, timed=False):
    """Reserve later benign traffic. Keep repeated positive inputs in one partition."""
    for i, entry in enumerate(ordered):
        key = entry[1] if timed else entry
        if label == "benign":
            if i < len(ordered)*3//5:
                yield "fit", entry
                continue
            development = i < len(ordered)*4//5
        else:
            data = json.dumps(key, separators=(",", ":")).encode()
            development = hashlib.sha256(data).digest()[0] < 128
        if development == (split == "development"):
            yield "score", entry


def lab_rows(path, split, *, timed=False):
    import pyarrow.parquet as pq

    grouped = defaultdict(list)
    with tarfile.open(verified(path, LAB), "r:gz") as archive:
        source = archive.extractfile("data/corpus/labelled/testbed.parquet")
        table = pq.ParquetFile(source).read(columns=[
            "timestamp", "http_method", "url_path_raw", "url_query", "request_body",
            "request_content_type", "app", "label",
        ])
        if table.num_rows != 21136:
            raise ValueError("Unexpected lab record count")
        for row in table.to_pylist():
            label = {"benign": "benign", "attack": "malicious"}[row["label"]]
            url = row["url_path_raw"] + ("?" + row["url_query"] if row["url_query"] else "")
            key = row["http_method"], url, row["request_body"] or "", row["request_content_type"] or ""
            grouped[row["app"], label].append((row["timestamp"], key))
    for (app, label), pairs in grouped.items():
        ordered = sorted(pairs, key=lambda item: item[0])
        keys = ordered if timed else [key for _, key in ordered]
        for stage, key in lab_partition(keys, label, split, timed=timed):
            yield app, stage, label, key


def score(training, records, policies, *, drift=False):
    metrics = {name: Decisions() for name in ("rules", *policies)}
    unseen = {name: Decisions() for name in metrics}
    reasons = defaultdict(Counter)
    familiar = Counter()

    @lru_cache(maxsize=8192)
    def evaluate(key):
        req = request(key)
        result = engine.analyze(req, route_policy=(None, "monitor"))
        deviations = {name: profile.deviation(routes, req) for name, (routes, _) in policies.items()}
        return result["verdict"], deviations

    for (label, key), weight in records.items():
        verdict, deviations = evaluate(key)
        if key in training:
            familiar[label] += weight
        other = "benign" if label == "malicious" else "malicious"
        novel = key not in training and (other, key) not in records
        metrics["rules"].add(label, verdict, weight)
        if novel:
            unseen["rules"].add(label, verdict)
        for name, deviation in deviations.items():
            # Enforcing a profile can only add a BLOCK. Existing rule blocks stand.
            action = verdict
            if deviation and verdict != "BLOCK":
                action = "BLOCK" if profile.enforces(policies[name][1], deviation) else "MONITOR"
            metrics[name].add(label, action, weight)
            if novel:
                unseen[name].add(label, action)
            if label == "benign" and action == "BLOCK" and verdict != "BLOCK":
                reasons[name][deviation] += weight
    conflicts = sum(1 for label, key in records
                    if label == "benign" and ("malicious", key) in records)
    output = {"same_input_as_fit": dict(familiar), "distinct_label_input_pairs": len(records),
              "inputs_with_both_labels": conflicts}
    # Sensitivity analysis only. Never use holdout exclusions to select a policy.
    if unseen["rules"].counts["benign"] and unseen["rules"].counts["malicious"]:
        output["distinct_unseen"] = {name: metric.report() for name, metric in unseen.items()}
    for name, decisions in metrics.items():
        if drift:
            n, fp = decisions.counts["benign"], decisions.counts["benign_BLOCK"]
            if not n or decisions.counts["malicious"]:
                raise ValueError("Expected a benign-only drift sample")
            output[name] = {"benign": n, "fp": fp, "false_block_rate": fp/n,
                            "wilson95": interval(fp, n)}
        else:
            output[name] = decisions.report()
            if name != "rules":
                output[name]["screen"] = assess(output["rules"], output[name], *BUDGETS)
        if name != "rules":
            output[name]["extra_false_blocks"] = dict(reasons[name])
    return output


def compare(rows):
    groups = defaultdict(Counter)
    for app, stage, label, key in rows:
        if stage == "fit" and label != "benign":
            raise ValueError("Training requires benign records")
        groups[app, stage][label, key] += 1
    output = {}
    for app in sorted({app for app, _ in groups}):
        training = groups[app, "fit"]
        known = {key for _, key in training}
        policies = {name: (profile.learn((request(key) for _, key in training.elements()), structured=enabled), "block")
                    for name, enabled in (("exact", False), ("structured", True))}
        policies["known_routes"] = (policies["structured"][0], "known_routes")
        report = {"training_benign": training.total(), "training_distinct": len(known),
                  "holdout": score(known, groups[app, "score"], policies)}
        if (app, "drift") in groups:
            report["later_benign"] = score(known, groups[app, "drift"], policies, drift=True)
        output[app] = report
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--split", choices=("development", "test"), default="development")
    args = parser.parse_args()
    engine.ML_AVAILABLE = engine.DRIFT_AVAILABLE = False
    results = {"split": args.split}
    results.update(compare(lab_rows(args.folder / "testbed_corpus.tar.gz", args.split)))
    results.update(compare(sr_rows(args.folder / "srbh.csv", args.split)))
    print(json.dumps(results, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
