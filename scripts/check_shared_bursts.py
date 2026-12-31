"""Verify shared shadow counters using an ephemeral, loopback-only Redis."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from time import monotonic
import json
import os
import secrets
import subprocess as sp
from time import sleep

from redis import Redis, RedisError

from core.repeats import SharedBurstWindow

IMAGE = "redis:7-alpine@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe"


def sustained(clients, secret, seconds):
    """Eight paced clients, 25 operations each per second, two shared inputs."""
    windows = [SharedBurstWindow(c, secret, "load") for c in clients]
    barrier = Barrier(len(windows), timeout=5)
    start = monotonic() + .1

    def worker(index):
        samples = []
        for epoch in range(seconds):
            barrier.wait()
            for tick in range(25):
                target = start + epoch + tick / 25
                sleep(max(0, target - monotonic()))
                before = monotonic()
                flagged = windows[index].observe(epoch, "POST", "/test", str(index % 2), "", limit=3)
                samples.append((epoch, index % 2, flagged, before, monotonic()))
        return samples

    with ThreadPoolExecutor(len(windows)) as pool:
        observations = [row for batch in pool.map(worker, range(len(windows))) for row in batch]
    return reconcile(observations, seconds)


def reconcile(observations, seconds):
    from collections import defaultdict
    groups = defaultdict(list)
    timings = []
    for epoch, key, flag, before, after in observations:
        groups[epoch, key].append((flag, before, after))
        timings.append((after - before) * 1000)
    if len(observations) != seconds * 200:
        raise RuntimeError("Incomplete shared workload")
    for epoch in range(seconds):
        for key in (0, 1):
            batch = groups[epoch, key]
            if (len(batch) != 100 or sum(flag is True for flag, _, _ in batch) != 97
                    or sum(flag is False for flag, _, _ in batch) != 3
                    or max(end for _, _, end in batch) - min(begin for _, begin, _ in batch) >= 1):
                raise RuntimeError("Shared observations missed their count or timing budget")
    timings.sort()
    duration = max(r[4] for r in observations) - min(r[3] for r in observations)
    if duration < seconds - .1:
        raise RuntimeError("Workload ran ahead of schedule")
    return dict(events=len(timings), reviews=seconds * 194, clients=8, epochs=seconds,
                elapsed_seconds=round(duration, 3), p95_ms=round(timings[len(timings)*95//100-1], 3),
                p99_ms=round(timings[len(timings)*99//100-1], 3), max_ms=round(timings[-1], 3))


def check(port, password, seconds=0):
    secret = secrets.token_hex(32)
    clients = [Redis(host="127.0.0.1", port=port, password=password, socket_timeout=1,
                     socket_connect_timeout=1) for _ in range(8)]
    client = clients[0]
    for _ in range(60):
        try:
            if all(c.ping() for c in clients):
                break
        except RedisError:
            sleep(.1)
    else:
        raise RuntimeError("Temporary Redis unavailable")
    windows = [SharedBurstWindow(c, secret, "store", capacity=2) for c in clients]
    args = ("POST", "/fixture", "private-value", "application/json")

    def record(i):
        return windows[i % 8].observe(1, *args, limit=3)

    with ThreadPoolExecutor(8) as pool:
        flags = list(pool.map(record, range(200)))
    if flags.count(True) != 197 or flags.count(False) != 3:
        raise RuntimeError("Shared window missed a concurrent observation")
    if windows[0].observe(2, *args, limit=3) is not False or windows[1].observe(3, *args, limit=3) is not None:
        raise RuntimeError("Revision isolation or admission cap failed")
    if not record(0):
        raise RuntimeError("Capacity must preserve existing windows")
    if SharedBurstWindow(client, secret, "other").observe(1, *args, limit=3) is not False:
        raise RuntimeError("Applications shared a window")
    keys = list(client.scan_iter())
    if len(keys) != 5:
        raise RuntimeError("Unexpected Redis state")
    for key in keys:
        raw = key + client.dump(key)
        if any(value.encode() in raw for value in (*args, secret, "store")) or not 0 < client.pttl(key) <= 1000:
            raise RuntimeError("Redis data minimization or expiry failed")
        if client.type(key) == b"list" and client.llen(key) > 3:
            raise RuntimeError("Unbounded timestamp history")
    sleep(1.1)
    if client.exists(*keys) or record(0) is not False:
        raise RuntimeError("Window did not expire")
    sequences = [SharedBurstWindow(c, secret, "sequence/store", seconds=60) for c in clients]
    for window in sequences[:3]:
        window.observe(1, *args, limit=3)
    with ThreadPoolExecutor(8) as pool:
        hits = list(pool.map(lambda w: w.observe(1, *args, limit=3, consume=True), sequences))
    if hits.count(True) != 1:
        raise RuntimeError("Expected one access signal across concurrent successes")
    tagged = [SharedBurstWindow(c, secret, "cross-session/store", seconds=60) for c in clients]
    for sessions, expected in ((("a", "b", "a"), True), (("c", "b", "a"), False),
                               (("a", "", "b"), False)):
        for window, session in zip(tagged, sessions):
            window.observe(1, *args, limit=3, session=session * 32)
        with ThreadPoolExecutor(8) as pool:
            hits = list(pool.map(lambda w: w.observe(1, *args, limit=3, consume=True, session="c" * 32), tagged))
        if hits.count(True) != int(expected):
            raise RuntimeError("Cross-session transition did not reconcile across clients")
    if seconds:
        return sustained(clients, secret, seconds)
    return dict(clients=8, events=200, limit=3, reviews=flags.count(True), expiry=True,
                capacity=True, scoped=True, redacted=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, choices=(5, 60, 300), default=0)
    args = parser.parse_args()
    password = secrets.token_hex(32)
    container = sp.check_output([
        "docker", "run", "--rm", "-d", "-p", "127.0.0.1::6379", "--memory", "128m",
        "-e", "FIXTURE_PASSWORD", IMAGE, "sh", "-ec",
        'exec docker-entrypoint.sh redis-server --requirepass "$FIXTURE_PASSWORD" --save ""'],
        env=dict(os.environ, FIXTURE_PASSWORD=password), text=True).strip()
    try:
        address = sp.check_output(["docker", "port", container, "6379/tcp"], text=True).strip()
        if not address.startswith("127.0.0.1:"):
            raise RuntimeError("Expected loopback-only fixture")
        print(json.dumps(check(int(address.split(":")[1]), password, args.seconds), sort_keys=True))
    finally:
        sp.run(["docker", "rm", "-f", container], stdout=sp.DEVNULL, check=True)


if __name__ == "__main__":
    main()
