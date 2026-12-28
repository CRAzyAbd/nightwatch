import json
import unittest

from scripts.check_wordpress import summarize_order_profile


class OrderProfile(unittest.TestCase):
    def setUp(self):
        self.windows = [{"window": 0, "orders": 1, "reuse": False}, {"window": 1, "orders": 1, "reuse": True}]
        request = dict(wall_ms=80, cpu_ms=28, sql_ms=40, queries=96)
        draft = dict(wall_ms=20, cpu_ms=12, sql_ms=7, queries=9)
        self.row = dict(window=0, sample=0, php_request=request, create_order_from_cart=draft,
                        draft_query_groups={"select": {"queries": 9, "sql_ms": 7}})

    def test_reconcile_and_summarize_out_of_order(self):
        raw = "\n".join(json.dumps(dict(self.row, window=w)) for w in (1, 0))
        results = summarize_order_profile(raw, self.windows)
        self.assertEqual([r["reuse"] for r in results], [False, True])
        self.assertEqual(results[1]["create_order_from_cart"]["sql_wall_percent"], 35)
        self.assertEqual(results[0]["php_request"]["samples"], 1)

    def test_query_groups_reconcile_and_only_fixed_labels_are_exported(self):
        counts = self.row["draft_query_groups"]["select"]
        for groups in ({"unknown": counts}, {"select": dict(counts, sql_ms=6)}, {"select": dict(counts, queries=10)}):
            with self.subTest(groups=groups), self.assertRaises(RuntimeError):
                summarize_order_profile(json.dumps(dict(self.row, draft_query_groups=groups)), self.windows[:1])

    def test_server_profile_must_match_the_same_draft(self):
        raw = "\n".join(json.dumps(dict(self.row, window=w, mariadb={"queries": 9, "statement_ms": 5.6}))
                        for w in (0, 1))
        groups = summarize_order_profile(raw, self.windows, server=True)
        self.assertEqual(groups[1]["mariadb_draft"]["percent_of_wpdb_time"], 80)
        with self.assertRaisesRegex(RuntimeError, "MariaDB"):
            summarize_order_profile(raw.replace('"queries": 9, "statement_ms"', '"queries": 8, "statement_ms"'),
                                    self.windows, server=True)

    def test_missing_duplicate_or_impossible_intervals_fail(self):
        for rows in ([self.row], [self.row, self.row], [dict(self.row, sample=2)],
                     [dict(self.row, create_order_from_cart=dict(self.row["create_order_from_cart"], queries=100))]):
            with self.subTest(rows=rows), self.assertRaises(RuntimeError):
                summarize_order_profile("\n".join(map(json.dumps, rows)), self.windows)


if __name__ == "__main__":
    unittest.main()
