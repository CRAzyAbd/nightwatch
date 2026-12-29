"""Compare portable scoring strategies on public inputs in one offline process."""
import argparse
from collections import Counter
from functools import lru_cache
import hashlib
import json
from pathlib import Path
from time import perf_counter_ns
from unittest.mock import patch

from benchmark import portable
from core import engine
from ml.portable import FEATURES, MAX_BYTES, PortableEnsemble
from ml.voting import vote


class TrialModel:
    def __init__(self, model, cache):
        # Cache numeric inputs only. Scope is one model in one application and window.
        self.predict_row = lru_cache(maxsize=256 if cache else 0)(model.probabilities)

    def predict(self, features):
        row = tuple(features[k] for k in FEATURES)
        return vote(self.predict_row(row))


def compare(requests, model):
    modes = {"full": (False, False), "selective": (True, False),
             "cached": (False, True), "both": (True, True)}
    reference = []
    results = {}
    for order in (list(modes), list(reversed(modes))):
        for mode in order:
            skip, cache = modes[mode]
            trial = TrialModel(model, cache)
            times = []
            score_changes = omitted = 0
            with patch.multiple(engine, ML_AVAILABLE=True, _ensemble=trial):
                for i, req in enumerate(requests):
                    start = perf_counter_ns()
                    row = engine.analyze(req, route_policy=(None, "monitor"), record_drift=False,
                                         skip_strong_predictions=skip)
                    times.append(perf_counter_ns() - start)
                    rules = tuple(r["id"] for r in row["matched_rules"])
                    decision = (row["verdict"], row["ml_review"], rules)
                    if (row["ml_result"] or {}).get("error"):
                        raise RuntimeError("Prediction failed")
                    if len(reference) == i:
                        reference.append((decision, row["risk_score"], row["ml_result"]))
                    expected, risk, prediction = reference[i]
                    if decision != expected:
                        raise RuntimeError("Changed verdict, review flag or rule list")
                    if row["ml_result"] is None:
                        if not skip or not row["blocked"]:
                            raise RuntimeError("Unexpected skipped prediction")
                        omitted += 1
                    elif prediction != row["ml_result"]:
                        raise RuntimeError("Prediction mismatch")
                    score_changes += risk != row["risk_score"]
            stats = trial.predict_row.cache_info()
            if stats.hits + stats.misses + omitted != len(requests):
                raise RuntimeError("Incomplete replay")
            times.sort()
            summary = dict(predictions=stats.misses, cache_hits=stats.hits, skipped=omitted,
                           risk_changes=score_changes, decisions_checked=len(requests))
            entry = results.setdefault(mode, dict(counts=summary, windows=[]))
            if entry["counts"] != summary:
                raise RuntimeError("Inconsistent reversed run")
            entry["windows"].append({f"p{p}_us": times[(len(times)*p-1)//100]/1000 for p in (50, 95)})
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("bundle", type=Path)
    args = parser.parse_args()
    with args.bundle.open("rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    model = PortableEnsemble(data)
    summary = {}
    for app, _, rows in portable.select(portable.candidates(args.folder, Counter()), 500):
        summary[app] = compare([req for _, req in rows], model)
    print(json.dumps(dict(bundle_sha256=hashlib.sha256(data).hexdigest(), results=summary),
                     indent=2, sort_keys=True))
