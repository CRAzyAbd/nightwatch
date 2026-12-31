import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, main
from unittest.mock import patch

from core import engine, profile


def update(i, **fields):
    return {"method": "PUT", "url": f"/catalog/item-{i}/price",
            "headers": {"Content-Type": "application/json; charset=utf-8"}, "body": json.dumps(fields)}


class ContractTests(TestCase):
    def setUp(self):
        self.rows = [update(i, price=i, currency="GBP") for i in range(60)]
        self.rules = profile.learn(self.rows, structured=True)

    def test_new_id_and_explicit_opt_in(self):
        new = update(700, price=4.5, currency="EUR")
        self.assertIsNone(profile.deviation(self.rules, new))
        self.assertEqual(profile.deviation(profile.learn(self.rows), new), "ROUTE")
        self.assertEqual(profile.deviation(profile.learn(self.rows[:10]*10, structured=True), new), "ROUTE")
        self.assertNotIn("GBP", str(self.rules))

    def test_explicit_string_length_counts_decoded_characters(self):
        rule = next(iter(self.rules.values()))["json"]
        self.assertNotIn("string_length", rule)
        rule["string_length"] = {"currency": [2, 3]}
        routes = profile.parse(json.dumps(self.rules))
        for value in ("é€", "USD", "😀€"):
            self.assertIsNone(profile.deviation(routes, update(1, price=1, currency=value)))
        for value in ("", "x", "Euro"):
            req = update(1, price=1, currency=value)
            for mode, verdict in (("monitor", "MONITOR"), ("known_routes", "BLOCK")):
                result = engine.analyze(req, route_policy=(routes, mode))
                self.assertEqual(result["verdict"], verdict)
                self.assertEqual(result["matched_rules"][-1]["id"], "PROFILE_JSON_LENGTH")
        for invalid in ({}, {"price":[0,2]}, {"currency":[False,3]}, {"currency":[2,1]},
                        {"currency":[1,65537]}, {"missing":[1,2]}, None):
            rule["string_length"] = invalid
            with self.assertRaises(ValueError):
                profile.parse(json.dumps(self.rules))

    def test_anchored_segments(self):
        for path in ("/catalog/latest/price", "/catalog/12/extra/price", "/other/12/price",
                     "/catalog/12", "/catalog/" + "1"*65 + "/price"):
            self.assertEqual(profile.deviation(self.rules, dict(self.rows[0], url=path)), "ROUTE")
        self.assertEqual(profile.deviation(self.rules, dict(self.rows[0], method="POST")), "ROUTE")

    def test_malformed_and_types(self):
        for body, reason in [('{"price":4}', "JSON_REQUIRED"),
                             ('{"price":true,"currency":"EUR"}', "JSON_TYPE"),
                             ('{"price":2,"currency":"EUR","other":1}', "JSON_FIELD"),
                             ('{"price":1,"price":2}', "JSON_OBJECT"),
                             ('[]', "JSON_OBJECT"), ('', "JSON_OBJECT")]:
            self.assertEqual(profile.deviation(self.rules, dict(self.rows[0], body=body)), reason)

    def test_modes(self):
        with patch.object(engine, "ML_AVAILABLE", False):
            req = update(1, price="pending", currency="USD")
            for mode, expected in (("monitor", "MONITOR"), ("block", "BLOCK")):
                result = engine.analyze(req, route_policy=(self.rules, mode))
                self.assertEqual(result["verdict"], expected)
                self.assertEqual(result["matched_rules"][-1]["id"], "PROFILE_JSON_TYPE")

    def test_storage_and_schema_validation(self):
        with TemporaryDirectory() as tmp:
            file = Path(tmp) / "contract.json"
            file.write_text(json.dumps(self.rules))
            self.assertEqual(profile.load(file), self.rules)
            spec = next(iter(self.rules.values()))
            spec["json"]["required"].append("unknown")
            bad = Path(tmp) / "bad.json"
            bad.write_text(json.dumps(self.rules))
            with self.assertRaises(ValueError):
                profile.load(bad)

    def test_mixed_content_has_no_inferred_schema(self):
        mixed = self.rows + [dict(self.rows[0], headers={})]
        self.assertNotIn("json", next(iter(profile.learn(mixed, structured=True).values())))

    def test_exact_precedence_and_ambiguous_paths(self):
        basic = {"limits": {}, "numeric": []}
        ambiguous = {"@GET /a1/{id}": basic, "@GET /{id}/b2": basic}
        req = {"url": "/a1/b2"}
        self.assertEqual(profile.deviation(ambiguous, req), "ROUTE")
        ambiguous["GET /a1/b2"] = basic
        self.assertIsNone(profile.deviation(ambiguous, req))


if __name__ == "__main__":
    main()
