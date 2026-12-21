"""Write an opt-in application contract from an earlier reviewed benign window."""
import argparse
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


def draft(source, destination, *, structured=False, required_forms=False):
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
    args = parser.parse_args()
    print(json.dumps(draft(args.source, args.destination, structured=args.structured, required_forms=args.required_forms)))


if __name__ == "__main__":
    main()
