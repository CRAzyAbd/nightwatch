import os
from flask import g
from redis.exceptions import RedisError
from types import SimpleNamespace
from unittest import TestCase, main
from unittest.mock import patch

from urllib3._collections import HTTPHeaderDict

from api.operations import observe_authorization
from app import create_app


class BackendTests(TestCase):
    def test_strict_vocabulary(self):
        identity = ("X-Nightwatch-Identity", "service")
        decision = ("X-Nightwatch-Authorization", "deny")
        with patch("api.operations.AUTH_CONTEXT") as counter:
            for fields, tag in (([], "missing"), ([identity], "invalid"),
                                ([identity, decision, decision], "invalid"),
                                ([identity, (decision[0], "private")], "invalid")):
                observe_authorization(fields, 200)
                counter.labels.assert_called_with("unknown", "unknown", tag)
            observe_authorization([identity, decision], 403)
            counter.labels.assert_called_with("service", "deny", "reported")

    def test_denial_scope_and_expiry(self):
        with patch.dict(os.environ, UPSTREAM_DENIAL_LIMIT="3", UPSTREAM_AUTH_CONTEXT="1"):
            app = create_app()
        def report(expected, who="service", subjects=("a"*32,)):
            observe_authorization([("X-Nightwatch-Identity", who), ("X-Nightwatch-Authorization", "deny"),
                                   *(("X-Nightwatch-Subject", s) for s in subjects)], 403)
            counter.labels.assert_called_with(expected)
        with (app.app_context(), patch("api.operations.DENIALS") as counter,
              patch("core.repeats.monotonic", return_value=0) as clock):
            for _ in range(3):
                report("within_limit")
            report("unattributed", "anonymous")
            for subjects in ((), ("bad",), ("a"*32, "a"*32)):
                report("unattributed", subjects=subjects)
            report("within_limit", "authenticated")
            report("within_limit", subjects=("b"*32,))
            report("repeated")
            g.policy_revision = 1
            report("within_limit")
            g.policy_revision = 0
            clock.return_value = 60
            report("within_limit")
            with patch.object(app.extensions["denial_window"], "observe", side_effect=RedisError):
                report("redis")
            with patch.object(app.extensions["denial_window"], "observe", return_value=None):
                report("capacity")

    def test_requires_context(self):
        with patch.dict(os.environ, UPSTREAM_DENIAL_LIMIT="3"):
            with self.assertRaisesRegex(ValueError, "UPSTREAM_DENIAL_LIMIT"):
                create_app()

    def test_context_only_from_backend(self):
        app = create_app()
        headers = HTTPHeaderDict()
        headers.add("X-Nightwatch-Session", "d" * 32)
        headers.add("X-Nightwatch-Subject", "b" * 32)
        headers.add("X-Nightwatch-Identity", "authenticated")
        headers.add("X-Nightwatch-Authorization", "deny")
        headers.add("Set-Cookie", "a=1")
        headers.add("Set-Cookie", "b=2")
        upstream = SimpleNamespace(status_code=200, content=b"ok", raw=SimpleNamespace(headers=headers))
        with (patch("api.proxy.req_lib.request", return_value=upstream) as send,
              patch("api.operations.AUTH_CONTEXT") as counter):
            for enabled in (False, True):
                app.config["UPSTREAM_AUTH_CONTEXT"] = enabled
                response = app.test_client().get("/books", headers={
                    "X-Nightwatch-Session": "c" * 32,
                    "X-Nightwatch-Identity": "service", "X-Nightwatch-Authorization": "allow", "X-Nightwatch-Subject": "a"*32})
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.headers.getlist("Set-Cookie"), ["a=1", "b=2"])
                for name in ("X-Nightwatch-Session", "X-Nightwatch-Subject", "X-Nightwatch-Identity", "X-Nightwatch-Authorization"):
                    self.assertNotIn(name, response.headers)
                    self.assertNotIn(name.lower(), {k.lower() for k in send.call_args.kwargs["headers"]})
                if enabled:
                    counter.labels.assert_called_once_with("authenticated", "deny", "denied_success")
                else:
                    counter.labels.assert_not_called()


if __name__ == "__main__":
    main()
