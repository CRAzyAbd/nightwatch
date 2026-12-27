"""Reuse direct HTTPS connections for eligible reads of one configured origin."""
import os
from threading import local
from time import monotonic

from requests import Session
from requests.adapters import HTTPAdapter
from requests.utils import select_proxy


# Unknown headers may carry an application-specific credential. Match only
# ordinary read headers after Requests has applied cookies and netrc auth.
READ_HEADERS = frozenset({
    "accept", "accept-encoding", "accept-language", "cache-control", "connection",
    "host", "if-modified-since", "if-none-match", "pragma", "traceparent",
    "user-agent", "x-forwarded-for", "x-nightwatch-verdict",
})


class ReadConnections(local):
    """One idle connection per serving thread, replaced at least once per minute of use."""
    def __init__(self, origin):
        self.prefix = origin + "/"
        self.adapter = None
        self.trust = None
        self.opened = 0
        self.pid = os.getpid()

    def acquire(self, trust):
        now = monotonic()
        if self.adapter is None or now - self.opened >= 60 or self.pid != os.getpid() or trust != self.trust:
            if self.adapter is not None:
                self.adapter.close()
            self.adapter = HTTPAdapter(pool_connections=1, pool_maxsize=1, max_retries=0)
            self.trust = trust
            self.opened = now
            self.pid = os.getpid()
        return self.adapter

    def request(self, **kwargs):
        with ReadSession(self) as client:
            return client.request(**kwargs)


class ReadSession(Session):
    def __init__(self, connections):
        super().__init__()
        self.connections = connections

    def send(self, request, **kwargs):
        if (request.method not in {"GET", "HEAD"} or request.body is not None
                or not request.url.startswith(self.connections.prefix)
                or select_proxy(request.url, kwargs.get("proxies") or {})
                or not READ_HEADERS.issuperset(name.lower() for name in request.headers)):
            return super().send(request, **kwargs)

        # Session owns cookies and environment settings for this request. Only
        # the transport survives it. Restore the original adapter before close.
        adapter = self.adapters["https://"]
        self.adapters["https://"] = self.connections.acquire((kwargs.get("verify"), kwargs.get("cert")))
        try:
            return super().send(request, **kwargs)
        finally:
            self.adapters["https://"] = adapter


def configure(app):
    setting = os.getenv("UPSTREAM_TLS_REUSE", "0")
    if setting not in {"0", "1"}:
        raise ValueError("UPSTREAM_TLS_REUSE must be 0 or 1")
    if setting == "1":
        origin = app.config["TARGET_URL"]
        if not origin.startswith("https://"):
            raise ValueError("UPSTREAM_TLS_REUSE requires an HTTPS target")
        app.extensions["upstream_read_connections"] = ReadConnections(origin)
