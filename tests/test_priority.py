import unittest

from benchmark.priority import choose, stats


class PriorityTests(unittest.TestCase):
    def test_ties_and_existing_queue(self):
        rows = [("benign", .89)] * 500 + [("malicious", .9), ("malicious", .86)]
        self.assertEqual(choose(rows), (.8901, None))
        report = stats(rows, .8901)
        self.assertEqual(report["malicious"]["remaining"], 1)
        self.assertEqual(report["malicious"]["priority"], 1)
        self.assertEqual(report["benign"]["remaining"], 500)

    def test_no_priority_does_not_remove_reviews(self):
        rows = [("benign", .9)] * 100 + [("malicious", 1.)]
        self.assertEqual(choose(rows), (None, "insufficient_benign"))
        self.assertEqual(stats(rows, None)["malicious"]["remaining"], 1)
        self.assertEqual(choose([("benign", 1.)]*500 + rows), (None, "no_viable_priority"))

    def test_never_lowers_original_threshold(self):
        self.assertEqual(choose([("benign", .1)]*500 + [("malicious", .85)]), (.85, None))


if __name__ == "__main__":
    unittest.main()
