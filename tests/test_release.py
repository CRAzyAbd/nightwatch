import unittest

from scripts.release import version_tag


class ReleaseTests(unittest.TestCase):
    def test_version_names_are_qualified(self):
        self.assertEqual(version_tag("v1.3.0", "a" * 40), "nightwatch-local:v1.3.0-aaaaaaaaaaaa")
        for name in ("latest", "v01.0.0", "v1.2", "other/image:v1.0.0", "v1.2.3 extra"):
            with self.assertRaises(ValueError):
                version_tag(name, "a" * 40)
        with self.assertRaises(ValueError):
            version_tag("v1.0.0", "HEAD")


if __name__ == "__main__":
    unittest.main()
