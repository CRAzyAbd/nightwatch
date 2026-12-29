import unittest

from scripts.check_wordpress import reconcile_metadata


class MetadataTrace(unittest.TestCase):
    def setUp(self):
        self.writes = [[family, f"field{n}", "setter", "writer", 0.5]
                       for family, count in (("insert_item_meta", 9), ("insert_order_meta", 8))
                       for n in range(count)]
        self.groups = {f: {"queries": n, "sql_ms": n*0.5}
                       for f, n in (("insert_item_meta", 9), ("insert_order_meta", 8))}

    def test_each_field_reconciles_once_in_its_own_table(self):
        totals = {}
        reconcile_metadata(self.writes, self.groups, totals)
        self.assertEqual(len(totals), 17)
        self.assertEqual(sum(v[1] for v in totals.values()), 8.5)

    def test_duplicate_missing_unattributed_and_mistimed_writes_fail(self):
        for writes in (self.writes[1:], [self.writes[1], *self.writes[1:]],
                       [[*self.writes[0][:2], "unmapped", *self.writes[0][3:]], *self.writes[1:]],
                       [[*self.writes[0][:4], 0.1], *self.writes[1:]]):
            with self.subTest(writes=writes), self.assertRaises(RuntimeError):
                reconcile_metadata(writes, self.groups, {})


if __name__ == "__main__":
    unittest.main()
