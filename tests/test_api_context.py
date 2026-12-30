import json
import os
import unittest
from unittest.mock import patch

from app import create_app
from core import profile, engine

SCHEMA = dict(fields={"delivery": ["string"], "address": ["string"]}, required=["delivery"],
              enum={"delivery": ["ship", "collect"]}, required_when={"address": {"delivery": "ship"}})
SPEC = dict(limits={}, numeric=[], json=SCHEMA, shadow_source_limit=3, shadow_burst_limit=3)


class ContextTests(unittest.TestCase):
    def test_configuration(self):
        for bad in ({"address": {"delivery": "other"}}, {"other": {"delivery": "ship"}},
                    {"delivery": {"delivery": "ship"}}, {}, {"address": []}):
            with self.assertRaises(ValueError):
                profile.parse(json.dumps({"POST /order": dict(SPEC, json=dict(SCHEMA, required_when=bad))}))
        for bad in (True, -1, 2, 301):
            with self.assertRaises(ValueError):
                profile.parse(json.dumps({"POST /order": dict(SPEC, shadow_source_limit=bad)}))
        with self.assertRaises(ValueError):
            profile.parse(json.dumps({"@POST /order/{id}": SPEC}))

    def test_required_when(self):
        routes = profile.parse(json.dumps({"POST /order": SPEC}))
        for fields, reason in ((dict(delivery="ship"), "JSON_CONDITION"), (dict(delivery="collect"), None),
                               (dict(delivery="ship", address="A"), None), (dict(delivery="other"), "JSON_ENUM"),
                               (dict(delivery="ship", address=None), "JSON_TYPE"), ({}, "JSON_REQUIRED")):
            req = dict(method="POST", url="/order", headers={"Content-Type": "application/json"},
                       body=json.dumps(fields))
            self.assertEqual(profile.deviation(routes, req), reason)
            for mode in profile.MODES:
                self.assertEqual(engine.analyze(req, route_policy=(routes, mode))["blocked"],
                                 bool(reason and mode != "monitor"))

    def test_variable_bodies_and_shared_addresses(self):
        routes = profile.parse(json.dumps({"POST /order": SPEC}))
        with patch.dict(os.environ, WAF_MODE="shadow", SECURITY_EVENTS="1"):
            client = create_app().test_client()
        with (patch("core.profile.configured", return_value=(routes, "known_routes")),
              patch("api.proxy._forward_request", return_value="ok"),
              patch("core.repeats.monotonic", return_value=1.0) as clock,
              patch("api.operations.os.write", side_effect=lambda fd, line: len(line)) as write):
            for i in range(7):
                if i == 6:
                    clock.return_value = 2.0
                fields = dict(delivery="ship")
                if i != 1:
                    fields["address"] = f"private-{i}"
                ip = "192.0.2.4" if i == 3 else "192.0.2.5"
                response = client.post("/order", json=fields, environ_base={"REMOTE_ADDR": ip})
                self.assertEqual(response.status_code, 200)
                line = write.call_args.args[1].decode()
                self.assertNotRegex(line, "private|192[.]0|address")
                event = json.loads(line)
                self.assertEqual(event["source_burst"], i == 5)
                self.assertFalse(event["route_burst"])
                self.assertEqual(event["verdict"], "MONITOR" if i == 1 else "ALLOW")


if __name__ == "__main__":
    unittest.main()
