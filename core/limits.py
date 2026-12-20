"""Per-source, sliding log windows. Redis time keeps workers on the same clock."""
from collections import OrderedDict, deque
from functools import lru_cache
import os
from threading import Lock
import time
import uuid

from redis import Redis
from redis.backoff import NoBackoff
from redis.retry import Retry

# Bound memory even when a client is over quota. Each script invocation is atomic.
WINDOW = """
local t = redis.call('TIME')
local now = t[1] * 1000000 + t[2]
local seconds = tonumber(ARGV[1])
local limit = tonumber(ARGV[2])
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now - seconds * 1000000)
local count = redis.call('ZCARD', KEYS[1])
if count < limit then
    redis.call('ZADD', KEYS[1], now, ARGV[3])
    redis.call('EXPIRE', KEYS[1], seconds)
end
return count + 1
"""


@lru_cache(maxsize=2)
def connect(url):
    return Redis.from_url(url, socket_connect_timeout=0.4, socket_timeout=0.4,
                          retry=Retry(NoBackoff(), 0), health_check_interval=30)


def backend():
    url = os.getenv("REDIS_URL")
    return connect(url) if url else None


_lock = Lock()
_windows = OrderedDict()


def reset_proxy_window(ip):
    """Clear only the matching quota when an operator releases a source."""
    client = backend()
    if client is not None:
        client.delete(f"nightwatch:proxy:{ip}")
    else:
        with _lock:
            _windows.pop(("proxy", ip), None)


def count_attempt(scope, ip, seconds, limit):
    if seconds <= 0 or limit <= 0:
        raise ValueError("Rate limit and window must be positive")
    client = backend()
    if client is not None:
        key = f"nightwatch:{scope}:{ip}"
        return client.eval(WINDOW, 1, key, seconds, limit, uuid.uuid4().hex)
    # Single-process lab only. Use a bounded LRU to discard idle sources.
    with _lock:
        now = time.monotonic()
        key = (scope, ip)
        window = _windows.setdefault(key, deque())
        _windows.move_to_end(key)
        if len(_windows) > 50000:
            _windows.popitem(last=False)
        while window and window[0] <= now - seconds:
            window.popleft()
        count = len(window) + 1
        if count <= limit:
            window.append(now)
        return count
