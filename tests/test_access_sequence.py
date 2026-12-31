import os
import unittest
from unittest.mock import Mock, patch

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

    def test_cross_session_uses_only_one_valid_upstream_session(self):
        with (patch.dict(os.environ, UPSTREAM_SESSION_SEQUENCE="1", UPSTREAM_ACCESS_SEQUENCE="1",
                         UPSTREAM_AUTH_CONTEXT="1", UPSTREAM_DENIAL_LIMIT="3",
                         SHADOW_BURST_SHARED="1", POLICY_APP="store"),
              patch("api.operations.backend", return_value=Mock())):
            app = create_app()
        window = app.extensions["session_window"] = Mock()
        app.extensions["sequence_window"] = Mock()
        base = [("X-Nightwatch-Subject", "d" * 32), ("X-Nightwatch-Identity", "authenticated")]
        session = ("X-Nightwatch-Session", "e" * 32)
        with app.app_context(), patch("api.operations.CROSS_SESSION") as metric:
            window.observe.return_value = True
            observe_authorization(base + [session, ("X-Nightwatch-Authorization", "allow")], 204)
            metric.labels.assert_called_once_with("confirmed")
            self.assertEqual(window.observe.call_args.kwargs, dict(limit=3, consume=True, session=session[1]))
            for values in ([], [session, session], [("X-Nightwatch-Session", "invalid")]):
                observe_authorization(base + values + [("X-Nightwatch-Authorization", "deny")], 403)
                self.assertEqual(window.observe.call_args.kwargs, dict(limit=3, consume=False, session=""))
            window.observe.reset_mock()
            observe_authorization(base + [session, ("X-Nightwatch-Authorization", "allow")], 503)
            window.observe.assert_not_called()

    def test_disabled_by_default(self):
        self.assertNotIn("sequence_window", create_app().extensions)
        with patch.dict(os.environ, UPSTREAM_ACCESS_SEQUENCE="1"):
            with self.assertRaisesRegex(ValueError, "UPSTREAM_ACCESS_SEQUENCE"):
                create_app()


if __name__ == "__main__":
    unittest.main()
