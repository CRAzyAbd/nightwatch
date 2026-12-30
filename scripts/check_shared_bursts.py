"""Verify shared shadow counters using an ephemeral, loopback-only Redis."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
import secrets
import subprocess as sp
from time import sleep

from redis import Redis, RedisError

from core.repeats import SharedBurstWindow

IMAGE = "redis:7-alpine@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe"


def check(port, password):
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
    return dict(clients=8, events=200, limit=3, reviews=flags.count(True), expiry=True,
                capacity=True, scoped=True, redacted=True)


def main():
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
        print(json.dumps(check(int(address.split(":")[1]), password), sort_keys=True))
    finally:
        sp.run(["docker", "rm", "-f", container], stdout=sp.DEVNULL, check=True)


if __name__ == "__main__":
    main()
