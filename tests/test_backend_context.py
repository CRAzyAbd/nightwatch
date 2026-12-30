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

    def test_context_only_from_backend(self):
        app = create_app()
        headers = HTTPHeaderDict()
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
                    "X-Nightwatch-Identity": "service", "X-Nightwatch-Authorization": "allow"})
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.headers.getlist("Set-Cookie"), ["a=1", "b=2"])
                for name in ("X-Nightwatch-Identity", "X-Nightwatch-Authorization"):
                    self.assertNotIn(name, response.headers)
                    self.assertNotIn(name.lower(), {k.lower() for k in send.call_args.kwargs["headers"]})
                if enabled:
                    counter.labels.assert_called_once_with("authenticated", "deny", "denied_success")
                else:
                    counter.labels.assert_not_called()


if __name__ == "__main__":
    main()
