"""Offline comparison using trusted normal training records only."""
from argparse import ArgumentParser
import json
from pathlib import Path
from random import Random

from benchmark.corpora import verified, csic
from benchmark.run_benchmark import measure
from core import engine, profile


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    args = parser.parse_args()

    def read(name):
        return csic(verified(args.folder, name + ".txt"))

    routes = profile.learn(read("normalTrafficTraining"))
    anomalous = list(read("anomalousTrafficTest"))
    normal = list(read("normalTrafficTest"))
    rng = Random(42)
    rng.shuffle(anomalous)
    # Preserve the original three 1k partitions, then draw a separate 5k.
    for _ in range(3):
        selected = rng.sample(normal, 1000)
        used = {id(item) for item in selected}
        normal = [r for r in normal if id(r) not in used]

    engine.DRIFT_AVAILABLE = False
    bundled = engine.ML_AVAILABLE
    for name, good, other in (("previous", selected, anomalous[2000:3000]),
                              ("additional", rng.sample(normal, 5000), anomalous[3000:8000])):
        examples = [(r, 0) for r in good] + [(r, 1) for r in other]
        rng.shuffle(examples)
        for mode in ("rules", "profile", "bundled"):
            if mode == "bundled" and not bundled:
                continue
            engine.ML_AVAILABLE = mode == "bundled"
            policy = (routes, "block") if mode == "profile" else (None, "monitor")
            print(name, mode, json.dumps(measure(examples, route_policy=policy)), flush=True)


if __name__ == "__main__":
    main()
