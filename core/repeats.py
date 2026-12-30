"""Worker-local rolling counters for optional shadow telemetry."""
from collections import OrderedDict, deque
from hashlib import blake2b
import secrets
from threading import Lock
from time import monotonic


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

    def observe(self, revision, method, url, body, content_type, *, limit=None):
        threshold = self.threshold if limit is None else limit
        if not 1 <= threshold <= self.threshold:
            raise ValueError("Invalid route threshold")
        digest = blake2b(key=self._key, digest_size=16)
        for field in (str(revision), method, url, body, content_type):
            raw = field.encode("utf-8", "surrogatepass")
            digest.update(len(raw).to_bytes(8, "big"))
            digest.update(raw)
        key = digest.digest()
        with self._lock:
            now = monotonic()
            q = self._buckets.pop(key, None)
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
