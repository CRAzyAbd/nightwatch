"""Short-lived active sessions. Missing state always requires a new login."""
from collections import OrderedDict
from threading import Lock
import time

from core.limits import backend

_local = OrderedDict()
_lock = Lock()


def register(jti, ttl):
    cache = backend()
    if cache is not None:
        cache.set("nightwatch:session:" + jti, "1", ex=ttl)
        return
    with _lock:
        _local[jti] = time.monotonic() + ttl
        if len(_local) > 4096:
            _local.popitem(last=False)


def active(jti, *, consume=False):
    cache = backend()
    if cache is not None:
        key = "nightwatch:session:" + jti
        return bool(cache.getdel(key) if consume else cache.exists(key))
    with _lock:
        expires = _local.get(jti, 0)
        valid = expires > time.monotonic()
        if consume or not valid:
            _local.pop(jti, None)
        return valid
