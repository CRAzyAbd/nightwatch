"""Bounded rolling counters for optional shadow telemetry."""
from collections import OrderedDict, deque
from hashlib import blake2b
import hmac
import secrets
from threading import Lock
from time import monotonic


def fingerprint(secret, revision, method, url, body, content_type):
    digest = blake2b(key=secret, digest_size=16)
    for field in (str(revision), method, url, body, content_type):
        raw = field.encode("utf-8", "surrogatepass")
        digest.update(len(raw).to_bytes(8, "big"))
        digest.update(raw)
    return digest.digest()


class RepeatWindow:
    def __init__(self, threshold, capacity=1024, *, seconds=60):
        if seconds not in (1, 60) or not 1 <= threshold <= 300 or not 1 <= capacity <= 1024:
            raise ValueError("Invalid repeat window limits")
        self.seconds = seconds
        self.threshold = threshold
        self.capacity = capacity
        self._buckets = OrderedDict()
        self._key = secrets.token_bytes(32)
        self._lock = Lock()

    def observe(self, revision, method, url, body, content_type, *, limit=None, consume=False):
        threshold = self.threshold if limit is None else limit
        if not 1 <= threshold <= self.threshold:
            raise ValueError("Invalid route threshold")
        key = fingerprint(self._key, revision, method, url, body, content_type)
        with self._lock:
            now = monotonic()
            q = self._buckets.pop(key, None)
            if consume:
                return bool(q and len(q) >= threshold and q[-threshold] > now - self.seconds)
            if q is None:
                if len(self._buckets) >= self.capacity:
                    self._buckets.popitem(last=False)
                q = deque(maxlen=threshold)
            self._buckets[key] = q
            while q and q[0] <= now - self.seconds:
                q.popleft()
            above = len(q) >= threshold
            q.append(now)
            return above


# Keep only the last N timestamps. The Nth newest prior observation determines
# whether this request exceeds N in (now - 1s, now]. Use Redis time across hosts.
SHARED_WINDOW = """
local t = redis.call('TIME')
local now = t[1] * 1000000 + t[2]
local cutoff = now - 1000000 * tonumber(ARGV[3])
local limit = tonumber(ARGV[1])
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', cutoff)
if ARGV[4] == 'consume' then
    local oldest = redis.call('LINDEX', KEYS[2], limit - 1)
    local matched = false
    if oldest then
        matched = tonumber(string.match(oldest, '^%d+')) > cutoff
        if matched and ARGV[5] ~= '' then
            local entries = redis.call('LRANGE', KEYS[2], 0, limit - 1)
            for _, entry in ipairs(entries) do
                local tag = string.match(entry, ':(.+)$')
                if not tag or tag == '?' or tag == ARGV[5] then matched = false end
            end
            if ARGV[5] == '?' then matched = false end
        end
    end
    redis.call('DEL', KEYS[2])
    redis.call('ZREM', KEYS[1], KEYS[2])
    if matched then return 1 end
    return 0
end
if redis.call('ZCARD', KEYS[1]) >= tonumber(ARGV[2])
    and not redis.call('ZSCORE', KEYS[1], KEYS[2]) then
    return -1
end
redis.call('ZADD', KEYS[1], now, KEYS[2])
redis.call('PEXPIRE', KEYS[1], 1000 * tonumber(ARGV[3]))
local prior = redis.call('LINDEX', KEYS[2], limit - 1)
local entry = string.format('%.0f', now)
if ARGV[5] ~= '' then entry = entry .. ':' .. ARGV[5] end
redis.call('LPUSH', KEYS[2], entry)
redis.call('LTRIM', KEYS[2], 0, limit - 1)
redis.call('PEXPIRE', KEYS[2], 1000 * tonumber(ARGV[3]))
if prior and tonumber(string.match(prior, '^%d+')) > cutoff then return 1 end
return 0
"""


class SharedBurstWindow:
    """Atomic rolling signal. None means capacity was exhausted."""

    def __init__(self, client, secret, application, capacity=1024, *, seconds=1):
        self.seconds = seconds
        if seconds not in (1, 60) or not application or not 1 <= capacity <= 1024:
            raise ValueError("Expected a named application and bounded capacity")
        self.capacity = capacity
        self._key = hmac.digest(secret.encode(), (b"nightwatch/burst/v1/" if seconds == 1 else b"nightwatch/denials/v1/") + application.encode(), "sha256")
        scope = blake2b(b"scope", key=self._key, digest_size=16).hexdigest()
        self._prefix = "nightwatch:burst:{" + scope + "}:"
        self._record = client.register_script(SHARED_WINDOW)

    def observe(self, revision, method, url, body, content_type, *, limit, consume=False, session=None):
        if type(limit) is not int or not 3 <= limit <= 300:
            raise ValueError("Invalid route threshold")
        key = fingerprint(self._key, revision, method, url, body, content_type)
        # A separate namespace stores tagged events. An empty session marks a
        # missing upstream observation and cannot confirm a session transition.
        tag = ""
        if session is not None:
            tag = blake2b(session.encode(), key=self._key, digest_size=16).hexdigest() if session else "?"
        result = self._record(keys=[self._prefix + "active", self._prefix + key.hex()],
                              args=[limit, self.capacity, self.seconds, "consume" if consume else "record", tag])
        return None if result == -1 else result == 1
