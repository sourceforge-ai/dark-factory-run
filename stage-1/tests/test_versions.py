"""W2 unit tests for app.versions (R2, R7, R8)."""
import unittest

from app import versions as v


class ParseVersion(unittest.TestCase):
    def test_R7_valid(self):
        self.assertEqual(v.parse_version("1.2.3"), (1, 2, 3))
        self.assertEqual(v.parse_version("0.0.0"), (0, 0, 0))
        self.assertEqual(v.parse_version("999999999.999999999.999999999"), (999999999,) * 3)
        self.assertEqual(v.parse_version("10.20.30"), (10, 20, 30))

    def test_R7_invalid(self):
        bad = ["1.2", "01.2.3", "1.02.3", "1.2.03", "1.2.3 ", " 1.2.3", "1.2.3.4", "-1.0.0", "1.2.x", "1.2.3\n",
               "", "1..3", "...", "1.2.3-rc1", "+1.2.3", "v1.2.3", "1.2.1000000000", "1000000000.0.0", "1,2,3",
               "\u0661.2.3", "1.2.3\u00a0", "1_0.2.3", "0x1.2.3", "1.2.3\x00", "1.2.-3", "1.2.3."]
        for s in bad:
            with self.subTest(s=s):
                with self.assertRaises(ValueError):
                    v.parse_version(s)

    def test_R7_non_strings(self):
        for s in (None, 123, 1.2, ["1.2.3"], b"1.2.3", True):
            with self.subTest(s=s):
                with self.assertRaises((ValueError, TypeError)):
                    v.parse_version(s)

    def test_R7_numeric_order(self):
        self.assertGreater(v.parse_version("1.10.0"), v.parse_version("1.9.0"))
        self.assertGreater(v.parse_version("2.0.0"), v.parse_version("1.999999999.999999999"))
        self.assertGreater(v.parse_version("1.0.10"), v.parse_version("1.0.9"))


class InRange(unittest.TestCase):
    def r(self, i, f):
        return {"introduced": i, "fixed": f}

    def test_R2_introduced_inclusive_fixed_exclusive(self):
        rng = self.r("1.0.0", "1.2.0")
        self.assertFalse(v.in_range("0.9.9", rng))
        self.assertTrue(v.in_range("1.0.0", rng))
        self.assertTrue(v.in_range("1.1.9", rng))
        self.assertFalse(v.in_range("1.2.0", rng))
        self.assertFalse(v.in_range("1.10.0", rng))

    def test_R2_null_ends(self):
        self.assertTrue(v.in_range("0.0.0", self.r(None, "1.0.0")))
        self.assertFalse(v.in_range("1.0.0", self.r(None, "1.0.0")))
        self.assertTrue(v.in_range("1.0.0", self.r("1.0.0", None)))
        self.assertTrue(v.in_range("999999999.0.0", self.r("1.0.0", None)))
        self.assertFalse(v.in_range("0.9.0", self.r("1.0.0", None)))
        self.assertTrue(v.in_range("5.5.5", self.r(None, None)))

    def test_R2_numeric_not_lexical(self):
        self.assertTrue(v.in_range("1.10.0", self.r("1.9.0", "1.11.0")))
        self.assertFalse(v.in_range("1.9.0", self.r("1.10.0", None)))
        self.assertTrue(v.in_range("1.9.0", self.r(None, "1.10.0")))


class ValidRange(unittest.TestCase):
    def test_R2_valid(self):
        for r in ({"introduced": None, "fixed": None}, {"introduced": "1.0.0", "fixed": None},
                  {"introduced": None, "fixed": "1.0.0"}, {"introduced": "1.9.0", "fixed": "1.10.0"},
                  {"introduced": "0.0.0", "fixed": "0.0.1"}):
            with self.subTest(r=r):
                self.assertIs(v.valid_range(r), True)

    def test_R2_invalid(self):
        for r in ({"introduced": "1.0.0", "fixed": "1.0.0"}, {"introduced": "1.2.0", "fixed": "1.0.0"},
                  {"introduced": "1.0.0"}, {"fixed": "1.0.0"}, {}, {"introduced": "x", "fixed": None},
                  {"introduced": None, "fixed": "1.2"}, {"introduced": 1, "fixed": None},
                  {"introduced": None, "fixed": None, "extra": 1}, None, "1.0.0", ["1.0.0", "2.0.0"],
                  {"introduced": "1.10.0", "fixed": "1.9.0"}):
            with self.subTest(r=r):
                self.assertIs(v.valid_range(r), False)


class Names(unittest.TestCase):
    def test_R8_package(self):
        for s in ("a", "0", "a-b", "a" * 64, "0abc", "a--b", "a-"):
            with self.subTest(good=s):
                self.assertIs(v.valid_package_name(s), True)
        for s in ("", "-a", "A", "a_b", "a.b", "a" * 65, "a b", "\u00e9", "a/b", "a\n", "a:b", None, 5, ["a"]):
            with self.subTest(bad=s):
                self.assertIs(v.valid_package_name(s), False)

    def test_R8_id(self):
        for s in ("A", "a" * 64, "A_b.c:d-e", "1", "-", ".", ":", "_"):
            with self.subTest(good=s):
                self.assertIs(v.valid_id(s), True)
        for s in ("", "a" * 65, "a b", "a/b", "\u00e9", "a@b", "a\n", "a\t", None, 7, ["a"]):
            with self.subTest(bad=s):
                self.assertIs(v.valid_id(s), False)


if __name__ == "__main__":
    unittest.main()
