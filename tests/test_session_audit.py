"""Check observation windows and scope for offline cross-session audit counts."""
import unittest

from benchmark.session_sequences import evaluate


def event(second, session="a", decision="deny", **changes):
    return dict(dict(application="store", revision=1, subject="d" * 32,
                     second=second, session=session * 32, decision=decision), **changes)


class SessionAuditTests(unittest.TestCase):
    def test_only_new_session_within_window_counts_once(self):
        denied = [event(0), event(10, "b"), event(20)]
        success = event(59, "c", "allow")
        self.assertEqual(evaluate(denied + [success, success], "store"),
                         {"events": 5, "cross_session_success": 1})
        for other in (event(60, "c", "allow"), event(59, "b", "allow"),
                      dict(success, revision=2), dict(success, subject="e" * 32)):
            self.assertEqual(evaluate(denied + [other], "store"), {"events": 4})

    def test_eviction_and_invalid_events(self):
        rows = (event(i, subject=f"{i:032x}") for i in range(1025))
        self.assertEqual(evaluate(rows, "store"), {"events": 1025, "evictions": 1})
        for invalid in (event(-1), event(1, application="other"), event(1, subject="private"),
                        event(1, decision="unknown"), event(True), None):
            with self.assertRaises(ValueError):
                evaluate([invalid], "store")
        with self.assertRaises(ValueError):
            evaluate([event(2), event(1)], "store")


if __name__ == "__main__":
    unittest.main()
