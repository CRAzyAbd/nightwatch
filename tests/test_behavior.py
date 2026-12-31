import json
import os
from types import SimpleNamespace
from unittest import TestCase, main
from unittest.mock import patch

from urllib3._collections import HTTPHeaderDict

from app import create_app
from core.behavior import priority
from api.operations import behavior_snapshot


class BehaviorTests(TestCase):
    def test_correlated_signals_are_not_counted_twice(self):
        signals = dict(source_burst=True, route_burst=True, repeat=True, denial=True,
                       repeated_denial=True, string_length_review=True, ml_review=True)
        result = priority(signals)
        self.assertEqual(result["score"], 100)
        self.assertEqual(result["band"], "urgent")
        self.assertEqual(set(result["contributions"]),
                         {"source_burst", "repeated_denial", "string_length_review", "ml_review"})
        self.assertEqual(priority(dict(denied_success=True, **signals))["score"], 100)
        self.assertEqual(priority({"untrusted": True})["band"], "quiet")
        self.assertEqual(priority({"repeat": True})["band"], "low")
        self.assertEqual(priority({"source_burst": True})["band"], "review")

    def test_denial_and_burst_are_joined_on_one_response_only(self):
        with patch.dict(os.environ, WAF_MODE="shadow", UPSTREAM_AUTH_CONTEXT="1",
                        UPSTREAM_DENIAL_LIMIT="3", SECURITY_EVENTS="1"):
            app = create_app()
        client = app.test_client()
        spec = {"GET /catalog": dict(limits={}, numeric=[], shadow_source_limit=3)}
        headers = HTTPHeaderDict({"X-Nightwatch-Subject":"a"*32, "X-Nightwatch-Identity":"service",
                                  "X-Nightwatch-Authorization":"deny"})
        upstream = SimpleNamespace(status_code=403, content=b"ok", raw=SimpleNamespace(headers=headers))
        with (patch("core.profile.configured", return_value=(spec, "known_routes")),
              patch("core.repeats.monotonic", return_value=1),
              patch("api.proxy.req_lib.request", return_value=upstream),
              patch("api.operations.os.write", side_effect=lambda fd, line: len(line)) as emit):
            with app.app_context():
                before = behavior_snapshot()["counts"]["urgent"]
            for i in range(4):
                response = client.get("/catalog")
                self.assertEqual(response.status_code, 403)
                line = emit.call_args.args[1].decode()
                self.assertNotIn("a"*32, line)
                self.assertNotIn("catalog", line)
                event = json.loads(line)
                self.assertEqual(event["verdict"], "ALLOW")
                expected = {"repeated_denial": 45, "source_burst": 30} if i == 3 else {"denial": 10}
                if event["ml_review"]:
                    expected["ml_review"] = 10
                self.assertEqual(event["behavior"]["contributions"], expected)
                self.assertEqual(event["behavior"]["score"], sum(expected.values()))
            self.assertEqual(emit.call_count, 4)
            with app.app_context():
                self.assertEqual(behavior_snapshot()["counts"]["urgent"], before+1)
            headers["X-Nightwatch-Authorization"] = "allow"
            upstream.status_code = 200
            self.assertEqual(client.get("/other").status_code, 200)
            event = json.loads(emit.call_args.args[1])
            self.assertNotIn("repeated_denial", event["behavior"]["contributions"])


if __name__ == "__main__":
    main()
