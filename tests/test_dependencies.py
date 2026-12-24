"""Require recovery even when the outage drill itself fails."""
import unittest

from scripts.check_dependencies import exercise


class DependencyDrill(unittest.TestCase):
    def test_restart_after_failed_probe_or_unexpected_forward(self):
        for failed_probe in (True, False):
            calls = []

            def run(*args):
                calls.append(args)
                if failed_probe and args[-1] == "503":
                    raise RuntimeError("probe")
                return "fixture-200\n" * 3

            with self.assertRaises(RuntimeError):
                exercise(run)
            self.assertEqual((calls[-1][0], calls[-1][-1]), ("up", "db"))

    def test_missing_writes_fail_even_with_correct_delivery(self):
        def run(*args):
            if args[0] == "logs":
                return "fixture-200\n" * next(deliveries)
            return "6|5|5"

        deliveries = iter((2, 4, 6))
        with self.assertRaisesRegex(RuntimeError, "log count"):
            exercise(run)


if __name__ == "__main__":
    unittest.main()
