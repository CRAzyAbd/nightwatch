from subprocess import TimeoutExpired
import unittest
from unittest.mock import patch

from scripts import replica_probe


class ProbeTests(unittest.TestCase):
    def test_both_replicas_and_exact_decisions(self):
        with (patch.object(replica_probe, "query", side_effect=["2","1|1","1|1","2"]),
              patch.object(replica_probe.sp, "run") as run):
            replica_probe.verify_pair(2)
            self.assertEqual([call.args[0][-4] for call in run.call_args_list], ["python","python"])
            self.assertEqual([call.args[0][-5] for call in run.call_args_list], ["peer","waf"])
            self.assertTrue(all(call.kwargs["check"] for call in run.call_args_list))
            self.assertNotEqual(run.call_args_list[0].args[0][-1],run.call_args_list[1].args[0][-1])

    def test_wrong_version_or_unexpected_log_aborts(self):
        for answers in (["1"],["2","1|0"],["2","1|1","2|2"],["2","1|1","1|1","3"]):
            with (patch.object(replica_probe, "query", side_effect=answers),
                  patch.object(replica_probe.sp, "run"), self.assertRaises(RuntimeError)):
                replica_probe.verify_pair(2)

    def test_timeout_prevents_verification(self):
        with (patch.object(replica_probe, "query", return_value="2"),
              patch.object(replica_probe.sp, "run", side_effect=TimeoutExpired("docker", 20)),
              self.assertRaises(TimeoutExpired)):
            replica_probe.verify_pair(2)


if __name__ == "__main__":
    unittest.main()
