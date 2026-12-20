"""Offline rules-only validation. Do not log examples, send traffic or train models."""
import argparse
from collections import Counter
from hashlib import file_digest
import json
from pathlib import Path
import re
from zipfile import ZipFile

from core import engine, profile

DIGEST = "3c4c976f58cd2da61a543a237ede770529ceee59cdb09295a5998d420a8b30b8"
SELECTED = {"user-agent", "accept", "content-type"}
SECTION = re.compile(rb"(?m)^--([0-9a-f]+)-([A-Z])--\r?\n")


def intercepted(data, counts):
    """Select explicit interventions only. Never pass response or rule metadata to the engine."""
    marks = list(SECTION.finditer(data))
    parts = {}
    transaction = None
    for i, mark in enumerate(marks):
        key, name = mark.groups()
        if name == b"A":
            parts = {}
            transaction = key
            counts["transactions"] += 1
        if key != transaction:
            raise ValueError("Inconsistent archive section")
        end = marks[i+1].start() if i+1 < len(marks) else len(data)
        parts[name] = data[mark.end():end].rstrip(b"\r\n")
        if name != b"Z" or not re.search(rb"(?m)^Action: Intercepted\b", parts.get(b"H", b"")):
            continue
        counts["intercepted"] += 1
        lines = parts.get(b"B", b"").splitlines()
        fields = lines[0].split() if lines else []
        if len(fields) != 3 or not fields[2].startswith(b"HTTP/"):
            counts["unparsed"] += 1
            continue
        headers = {}
        for line in lines[1:]:
            k, _, v = line.partition(b":")
            k = k.decode("latin1").lower()
            if k in SELECTED:
                headers[k] = v.strip().decode("latin1")
        yield {"method": fields[0].decode("latin1"), "url": fields[1].decode("latin1"),
               "headers": headers, "body": parts.get(b"C", b"").decode("latin1")}


def decide(req, policy):
    return engine.analyze(req, route_policy=policy)["verdict"]


def public(path):
    with path.open("rb") as f:
        if file_digest(f, "sha256").hexdigest() != DIGEST:
            raise ValueError("Unexpected archive digest")
        counts = Counter()
        with ZipFile(f) as archive:
            for item in archive.infolist():
                if item.filename.endswith("/modsec_audit.anon.log"):
                    counts["days"] += 1
                    for req in intercepted(archive.read(item), counts):
                        counts[decide(req, (None, "monitor"))] += 1
    scored = sum(counts[v] for v in ("BLOCK", "MONITOR", "ALLOW"))
    if counts["days"] != 30 or not scored or scored + counts["unparsed"] != counts["intercepted"]:
        raise ValueError("Incomplete archive")
    return {"counts": dict(counts), "scored": scored, "block_agreement": counts["BLOCK"] / scored}


def labelled(lines, routes=None):
    counts = Counter()
    for index, line in enumerate(lines, 1):
        try:
            row = json.loads(line)
            label = row.pop("label")
            if (label not in ("benign", "malicious") or not isinstance(row["url"], str)
                    or not row["url"].startswith("/") or set(row) - {"method", "url", "body", "headers"}
                    or not all(isinstance(row.get(k, ""), str) for k in ("method", "body"))
                    or not isinstance(row.get("headers", {}), dict)
                    or not all(k.lower() in SELECTED and isinstance(v, str)
                               for k, v in row.get("headers", {}).items())):
                raise ValueError()
        except (KeyError, AttributeError, ValueError, TypeError):
            raise ValueError(f"Invalid record at line {index}") from None
        verdict = decide(row, (routes, "block"))
        counts[label] += 1
        counts[label + "_" + verdict] += 1
    if not counts["benign"] or not counts["malicious"]:
        raise ValueError("Both independently reviewed classes are required")
    tp, fp = counts["malicious_BLOCK"], counts["benign_BLOCK"]
    return {"counts": dict(counts), "recall": tp / counts["malicious"],
            "false_block_rate": fp / counts["benign"], "precision": tp/(tp+fp) if tp+fp else None}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--archive", type=Path)
    source.add_argument("--labelled", type=Path)
    parser.add_argument("--profile", type=Path)
    args = parser.parse_args()
    engine.ML_AVAILABLE = engine.DRIFT_AVAILABLE = False
    if args.archive:
        if args.profile:
            parser.error("Profiles require a matching application's labelled holdout")
        result = public(args.archive)
    else:
        with args.labelled.open(encoding="utf-8") as f:
            result = labelled(f, profile.load(args.profile) if args.profile else None)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
