"""Repeat the hourly backtest across deterministic workload shifts."""
from datetime import date, timedelta
import json
from random import Random

from benchmark.adaptive import evaluate


def compare():
    start = date(2026, 1, 1)
    routes = {"GET /catalog": dict(limits={},numeric=[],shadow_burst_limit=12)}
    results = {}
    for scenario in ("stable","weekly","growth","promotion","sparse"):
        random = Random(42)
        rows = []
        for day in range(84):
            if scenario == "sparse" and day % 3:
                continue
            stamp = start + timedelta(days=day)
            volume = 8 + random.randrange(4)
            if scenario == "weekly" and stamp.weekday() >= 5:
                volume += 5
            if scenario == "growth":
                volume += day//12
            if scenario == "promotion" and 42 <= day < 49:
                volume += 9
            malicious = day % 9 == 5
            rows.append(dict(application="demo",route="GET /catalog",hour=12,day=stamp.isoformat(),
                             peak=volume+(4 if malicious else 0),label="malicious" if malicious else "benign"))
        results[scenario] = evaluate(routes,"demo",rows,start+timedelta(days=84))
    return results


if __name__=="__main__":
    print(json.dumps(compare(),indent=2,sort_keys=True))
