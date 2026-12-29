import json
import unittest
from unittest.mock import patch

from api.policies import candidate
from benchmark.later_validation import cart_checks, wordpress_checks
from core import engine, profile
from tests.test_contracts import update

SCHEMA = dict(fields=dict(price=["number"], currency=["string"]), required=["price"],
              enum=dict(currency=["USD", "EUR"]), integer_range=dict(price=[0, 5000]))


def document(spec):
    return json.dumps({"@PUT /catalog/{id}/price": dict(limits={}, numeric=[], json=spec)})


class ValuePolicyTests(unittest.TestCase):
    def test_later_contract_cases(self):
        with patch.object(engine, "ML_AVAILABLE", False):
            self.assertEqual(cart_checks(), {"valid_ALLOW": 50, "invalid_BLOCK": 94})
            self.assertEqual(wordpress_checks(), {"ALLOW": 120})

    def test_range_and_case_sensitive_options(self):
        routes = profile.parse(candidate(document(SCHEMA)))
        for fields in (dict(price=0), dict(price=5000, currency="EUR")):
            self.assertIsNone(profile.deviation(routes, update(7, **fields)))
        for fields, reason in [(dict(price=5, currency="eur"), "JSON_ENUM"),
                               (dict(price=5, currency=None), "JSON_TYPE"),
                               (dict(price=True), "JSON_TYPE"), (dict(price=3.0), "JSON_RANGE"),
                               (dict(price=-1), "JSON_RANGE"), (dict(price=5001), "JSON_RANGE"),
                               (dict(currency="EUR"), "JSON_REQUIRED")]:
            self.assertEqual(profile.deviation(routes, update(7, **fields)), reason)
        self.assertIsNone(profile.deviation(profile.parse(document(dict(
            fields=SCHEMA["fields"], required=[]))), update(7, price=3.5, currency="GBP")))

    def test_reviewed_configuration_only(self):
        for extra in (dict(enum={"new": ["a"]}), dict(enum=dict(currency=["USD", "USD"])),
                      dict(enum=dict(currency=["a b"])), dict(enum=dict(currency=[{}])),
                      dict(enum=dict(price=["abc"])), dict(integer_range=dict(price=[1, 0])),
                      dict(integer_range=dict(price=[0, True])), dict(integer_range=dict(price=[0, 2**53])),
                      dict(integer_range={}), dict(integer_range=dict(price=[1]))):
            with self.assertRaises(ValueError):
                profile.parse(document(SCHEMA | extra))
        learned = profile.learn([update(i, price=5, currency="USD") for i in range(60)], structured=True)
        self.assertNotIn("USD", str(learned))
        self.assertNotIn("integer_range", str(learned))

    def test_profile_mode_and_rule_floor(self):
        routes = profile.parse(document(SCHEMA))
        with patch.object(engine, "ML_AVAILABLE", False):
            for mode, expected in (("monitor", "MONITOR"), ("known_routes", "BLOCK"), ("block", "BLOCK")):
                result = engine.analyze(update(7, price=5001), route_policy=(routes, mode))
                self.assertEqual(result["verdict"], expected)
                self.assertEqual(result["matched_rules"][-1]["id"], "PROFILE_JSON_RANGE")


if __name__ == "__main__":
    unittest.main()
