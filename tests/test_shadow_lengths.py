import json
import os
import unittest
from unittest.mock import patch

from api.operations import REGISTRY
from app import create_app
from core import profile


SPEC = dict(limits={}, numeric=[], json=dict(fields={"title": ["string"]}, required=[]),
            shadow_string_lengths={"title": [2, 5]})


class LengthTests(unittest.TestCase):
    def test_bounds_and_schema(self):
        for invalid in ({}, [], {"price": [1, 2]}, {"title": [1]}, {"title": [False, 1]},
                        {"title": [-1, 2]}, {"title": [3, 1]}, {"title": [0, 65537]}):
            with self.assertRaises(ValueError):
                profile.parse(json.dumps({"POST /news": dict(SPEC, shadow_string_lengths=invalid)}))
        for route, spec in (("@POST /news/{id}", SPEC), ("POST /news", dict(SPEC, json=None)),
                            ("POST /news", dict(SPEC, json=dict(fields={"title": ["number"]}, required=[])))):
            with self.assertRaises(ValueError):
                profile.parse(json.dumps({route: spec}))

    def test_only_forwardable_shadow_requests_and_redacted_events(self):
        routes = profile.parse(json.dumps({"POST /news": SPEC}))
        metric = "nightwatch_shadow_string_lengths_total"
        before = REGISTRY.get_sample_value(metric)
        for mode in ("shadow", "enforce"):
            with patch.dict(os.environ, WAF_MODE=mode, SECURITY_EVENTS="1"):
                client = create_app().test_client()
            with (patch("core.profile.configured", return_value=(routes, "known_routes")),
                  patch("api.proxy._forward_request", return_value="ok"),
                  patch("api.operations.os.write", side_effect=lambda fd, line: len(line)) as write):
                for data, flag in (({}, False), ({"title": "é☀"}, False), ({"title": "daily"}, False),
                                   ({"title": "x"}, True), ({"title": "private"}, True),
                                   ({"title": "private", "extra": 1}, False)):
                    response = client.post("/news", json=data)
                    self.assertEqual(response.status_code, 403 if "extra" in data and mode == "enforce" else 200)
                    line = write.call_args.args[1].decode()
                    self.assertNotRegex(line, "title|private|news")
                    event = json.loads(line)
                    self.assertEqual(event["string_length_review"], flag and mode == "shadow")
                    if flag:
                        self.assertEqual(event["verdict"], "ALLOW")
        self.assertEqual(REGISTRY.get_sample_value(metric), before + 2)


if __name__ == "__main__":
    unittest.main()
