"""Measure advisory display volume offline. Never emit addresses or request data."""
import argparse
from collections import Counter
from datetime import datetime
from functools import lru_cache
import hashlib
import json
from pathlib import Path
from unittest.mock import patch

from benchmark import public_apps
from core import alerts, engine
from ml.portable import MAX_BYTES, PortableEnsemble


def measure(events, size, labels=None):
    totals = Counter()
    if labels is not None:
        totals.update(positive_advisories=0, positive_representatives=0, mixed_groups=0,
                      positives_behind_benign=0)
    for offset in range(0, len(events), size):
        logs = [dict(row, timestamp=stamp, id=i, ip=source)
                for stamp, i, source, row in events[offset:offset+size]]
        groups = alerts.advisories(logs)
        ids = [i for group in groups["groups"] for i in group["ids"]]
        expected = [row["id"] for row in logs if row["ml_review"]]
        if sorted(ids) != sorted(expected):
            raise ValueError("Missing or repeated member")
        # Ground truth is joined after grouping and never influences the representative.
        if labels is not None:
            for group in groups["groups"]:
                positive = [labels[i] == "malicious" for i in group["ids"]]
                totals["positive_advisories"] += sum(positive)
                totals["positive_representatives"] += int(positive[0])
                totals["mixed_groups"] += int(any(positive) and not all(positive))
                if not positive[0]:
                    totals["positives_behind_benign"] += sum(positive)
        totals["pages"] += 1
        totals["alerts"] += len(ids)
        totals["visible"] += groups["rows"]
        totals["folded"] += groups["collapsed"]
    return dict(totals)


def evaluate(folder, raw, *, mixed=False):
    @lru_cache(maxsize=512)
    def decision(key):
        req = public_apps.request(key)
        result = engine.analyze(req, route_policy=(None, "monitor"))
        if result["scoring_mode"] != "hybrid":
            raise ValueError("Expected the original model")
        return dict(method=req["method"][:10], url=req["url"].partition("?")[0][:500],
                    verdict=result["verdict"], shadow_verdict=None, ml_review=result["ml_review"],
                    ml_score=result["ml_score"], risk_score=result["risk_score"],
                    ml_agreement=result["ml_result"].get("agreement"))

    events, sources = [], {}
    labels = {} if mixed else None
    rows = public_apps.sr_rows(folder / "srbh.csv", "test", with_context=True)
    with patch.multiple(engine, ML_AVAILABLE=True, _ensemble=PortableEnsemble(raw), DRIFT_AVAILABLE=False):
        for i, (_, stage, label, (stamp, source, key)) in enumerate(rows):
            if stage != ("score" if mixed else "drift"):
                continue
            if mixed:
                labels[i] = label
            elif label != "benign":
                raise ValueError("Expected later benign observations")
            time = datetime.strptime(stamp, "%d/%b/%Y:%H:%M:%S %z")
            events.append((time, i, sources.setdefault(source, len(sources)), decision(key)))
    events.sort(reverse=True)
    ordered = [(t.isoformat(), i, source, row) for t, i, source, row in events]
    return dict(bundle_sha256=hashlib.sha256(raw).hexdigest(), records=len(events),
                page_size=50, **measure(ordered, 50, labels))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--mixed", action="store_true", help="Check July 19 mixed labels after grouping")
    args = parser.parse_args()
    with args.bundle.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    with patch.dict("os.environ", WORDPRESS_BLOCKS="0", WOOCOMMERCE_CART_TOKENS="0"):
        print(json.dumps(evaluate(args.folder, raw, mixed=args.mixed), indent=2, sort_keys=True))
