import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import unittest

from ml.portable import FEATURES, MAX_BYTES, PortableEnsemble, get_ensemble


class PortableTests(unittest.TestCase):
    def model(self, **overrides):
        split = [0, 0, 0, 1]
        config = dict(format="nightwatch-trees-v1", features=FEATURES,
                      mean=[0] * len(FEATURES), scale=[1] * len(FEATURES),
                      rf=[split], xgb=[split], lgbm=[split], bias=0)
        return PortableEnsemble(json.dumps(config | overrides).encode())

    def test_fresh_lab_missing_required_and_unapproved_model(self):
        with TemporaryDirectory() as folder, patch.dict(os.environ, {}, clear=True):
            path = Path(folder) / "ensemble.json"
            with patch("ml.portable.BUNDLE", path):
                self.assertIsNone(get_ensemble())
                os.environ["REQUIRE_ML"] = "1"
                with self.assertRaisesRegex(RuntimeError, "Missing"):
                    get_ensemble()
                path.write_text("invalid")
                os.environ["ML_BUNDLE_SHA256"] = "0" * 64
                with self.assertRaisesRegex(ValueError, "digest"):
                    get_ensemble()

    def test_split_boundary_and_vote(self):
        row = dict.fromkeys(FEATURES, 0)
        model = self.model()
        result = model.predict(row)
        self.assertEqual(result["model_probabilities"],
                         {"RandomForest": 0.0, "LightGBM": 0.5, "XGBoost": 0.7311})
        self.assertEqual(result["label"], "benign")
        row[FEATURES[0]] = 1
        self.assertEqual(model.predict(row)["agreement"], "unanimous_attack")

    def test_grouped_trees_preserve_order_thresholds_and_rounding(self):
        from benchmark.inference import reference
        def split(x):
            return [0, 0, x, [1, 1, -x, x]]

        trees = [split(1e8), split(1), split(-1e8), 2, -2, [0, .01, .5, 1], split(.25)]
        model = self.model(xgb=trees)
        self.assertEqual(len(model._runs), 4)
        for x in (-1, 0, 1e-10, .01, .1, 1):
            for y in (.1, 1 - 1e-9, 1, 2):
                row = [x, y] + [0] * (len(FEATURES) - 2)
                self.assertEqual(model.probabilities(row), reference(model, row))

    def test_reject_incompatible_or_unbounded_models(self):
        deep = 1
        for _ in range(17):
            deep = [0, 1, deep, 0]
        for changes in (dict(features=FEATURES[::-1]), dict(format="unknown"),
                        dict(rf=[]), dict(rf=[2]), dict(lgbm=[deep]), dict(xgb=[0] * 201),
                        dict(mean=[]), dict(scale=[0] * len(FEATURES)), dict(bias=float("inf")),
                        dict(rf=[[len(FEATURES), 0, 0, 1]]), dict(xgb=[[1, 1]])):
            with self.subTest(fields=changes.keys()), self.assertRaises(ValueError):
                self.model(**changes)
        with self.assertRaisesRegex(ValueError, "Oversize"):
            PortableEnsemble(b" " * (MAX_BYTES + 1))


if __name__ == "__main__":
    unittest.main()
