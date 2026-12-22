"""Write an opt-in application contract from an earlier reviewed benign window."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path

from benchmark.field_validation import records
from core import profile


def trusted(stream):
    for index, (label, row) in enumerate(records(stream), 1):
        if label != "benign":
            raise ValueError(f"Expected only approved benign traffic at line {index}")
        yield row


def screen(training, validation, minimum=100, checks=25, *, required_forms=True):
    """Retain supported exact routes with no deviations on disjoint normal inputs."""
    routes = profile.learn(training, required_forms=required_forms)
    support = Counter(profile.fields(req)[0] for req in training)
    seen, failed = Counter(), set()
    for req in validation:
        route = profile.fields(req)[0]
        seen[route] += 1
        if profile.deviation(routes, req):
            failed.add(route)
    return {k: v for k, v in routes.items() if support[k] >= minimum and seen[k] >= checks
            and k not in failed and v["limits"]}


def distinct(path):
    with path.open(encoding="utf-8") as stream:
        return {json.dumps(row, sort_keys=True): row for row in trusted(stream)}


def draft(source, destination, *, structured=False, required_forms=False, validation=None):
    if validation is not None:
        if structured:
            raise ValueError("Screening requires exact routes")
        training, checks = distinct(source), distinct(validation)
        routes = screen(list(training.values()), [row for k, row in checks.items() if k not in training],
                        required_forms=required_forms)
        if not routes:
            raise ValueError("No supported routes passed independent validation")
    else:
        with source.open(encoding="utf-8") as stream:
            routes = profile.learn(trusted(stream), structured=structured, required_forms=required_forms)
    payload = json.dumps(routes, indent=2, sort_keys=True) + "\n"
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(payload)
    return {"routes": len(routes), "templates": sum(k.startswith("@") for k in routes),
            "json_schemas": sum("json" in spec for spec in routes.values())}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--structured", action="store_true")
    parser.add_argument("--required-forms", action="store_true",
                        help="Draft common form keys after at least 30 observations. Review before use.")
    parser.add_argument("--validation", type=Path, help="Separate reviewed benign JSONL for exact-route screening")
    args = parser.parse_args()
    print(json.dumps(draft(args.source, args.destination, structured=args.structured, required_forms=args.required_forms,
                           validation=args.validation)))


if __name__ == "__main__":
    main()
