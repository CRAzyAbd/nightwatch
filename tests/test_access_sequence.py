import os
import unittest
from unittest.mock import patch

from flask import g
from redis.exceptions import RedisError

from api.operations import observe_authorization
from app import create_app
from core.behavior import priority


class AccessSequenceTests(unittest.TestCase):
    def test_success_consumes_only_the_matching_sequence(self):
        with patch.dict(os.environ, UPSTREAM_ACCESS_SEQUENCE="1", UPSTREAM_DENIAL_LIMIT="3",
                        UPSTREAM_AUTH_CONTEXT="1"):
            app = create_app()

        def record(decision="deny", status=403, subject="a", revision=1):
            g.policy_revision = revision
            g.behavior_signals = {}
            observe_authorization([("X-Nightwatch-Identity", "service"), ("X-Nightwatch-Subject", subject*32),
                                   ("X-Nightwatch-Authorization", decision)], status)
            return g.behavior_signals

        with (app.app_context(), patch("core.repeats.monotonic", return_value=0) as clock,
              patch("api.operations.SEQUENCES") as counts):
            for _ in range(3):
                record()
            self.assertFalse(record("allow", 200, "b"))
            self.assertFalse(record("allow", 200, revision=2))
            self.assertFalse(record("allow", 500))
            self.assertEqual(priority(record("allow", 204))["band"], "urgent")
            counts.labels.assert_called_once_with("allowed_after_denials")
            self.assertFalse(record("allow", 200))
            self.assertTrue(record()["repeated_denial"])
            self.assertFalse(record("allow", 200))
            for _ in range(3):
                record()
            clock.return_value = 60
            self.assertFalse(record("allow", 200))
            with patch.object(app.extensions["sequence_window"], "observe", side_effect=RedisError):
                self.assertFalse(record("allow", 200))
                counts.labels.assert_called_with("redis")
            self.assertFalse(record("allow", 200, "z"))
            counts.labels.assert_called_with("unattributed")

    def test_disabled_by_default(self):
        self.assertNotIn("sequence_window", create_app().extensions)
        with patch.dict(os.environ, UPSTREAM_ACCESS_SEQUENCE="1"):
            with self.assertRaisesRegex(ValueError, "UPSTREAM_ACCESS_SEQUENCE"):
                create_app()


if __name__ == "__main__":
    unittest.main()
