"""Item A tests: versions in four ecosystems (stage-2.md "Ecosystems" and "Versions"; ledger S5-S11).

API under test (stage-2/app/versions.py, in addition to what stage 1 used):
    parse(ecosystem, text)         -> comparable key; raises ValueError for text that is not a version of the
                                      ecosystem, is longer than 64 characters, is not a str, or for an unknown ecosystem.
                                      Keys of "the same version" are equal (==) and keys order like compare.
    compare(ecosystem, a, b)       -> -1, 0 or 1 on texts (ValueError for invalid text)
    same(ecosystem, a, b)          -> bool, True when neither is older
    in_range(ecosystem, v, range)  -> bool; v is text; range is {"introduced": text|None, "fixed": text|None}
                                      in the same ecosystem; introduced inclusive, fixed exclusive.
Texts are written exactly as in the examples of the specification.
"""
import unittest

from app import versions as V

ECOS = ("plain", "wren", "heron", "crane")


class Base(unittest.TestCase):
    eco = None

    def valid(self, *texts):
        for t in texts:
            with self.subTest(valid=t):
                V.parse(self.eco, t)

    def invalid(self, *texts):
        for t in texts:
            with self.subTest(invalid=t):
                with self.assertRaises(ValueError):
                    V.parse(self.eco, t)

    def chain(self, *texts):
        """Each text is strictly older than every later one."""
        for i, a in enumerate(texts):
            for b in texts[i + 1:]:
                with self.subTest(a=a, b=b):
                    self.assertEqual(V.compare(self.eco, a, b), -1)
                    self.assertEqual(V.compare(self.eco, b, a), 1)
                    self.assertFalse(V.same(self.eco, a, b))
                    self.assertLess(V.parse(self.eco, a), V.parse(self.eco, b))
                    self.assertGreater(V.parse(self.eco, b), V.parse(self.eco, a))

    def equal(self, *texts):
        """All of them are the same version."""
        for a in texts:
            for b in texts:
                with self.subTest(a=a, b=b):
                    self.assertEqual(V.compare(self.eco, a, b), 0)
                    self.assertTrue(V.same(self.eco, a, b))
                    self.assertEqual(V.parse(self.eco, a), V.parse(self.eco, b))

    def inside(self, v, introduced, fixed, want):
        with self.subTest(v=v, introduced=introduced, fixed=fixed):
            self.assertIs(V.in_range(self.eco, v, {"introduced": introduced, "fixed": fixed}), want)


class General(unittest.TestCase):
    def test_unknown_ecosystem_is_rejected(self):
        for eco in ("", "Plain", "pip", "npm", None, 5):
            with self.subTest(eco=eco):
                with self.assertRaises(ValueError):
                    V.parse(eco, "1.0.0")

    def test_non_strings_are_rejected(self):
        for eco in ECOS:
            for bad in (None, 1, 1.5, ["1.0.0"], b"1.0.0", True):
                with self.subTest(eco=eco, bad=bad):
                    with self.assertRaises(ValueError):
                        V.parse(eco, bad)

    def test_64_character_limit_for_every_ecosystem(self):
        cases = {
            "plain": ("999999999.999999999.999999999", None),
            "wren": ("1.0.0-" + "a" * 58, "1.0.0-" + "a" * 59),
            "heron": ("999999999!999999999.999999999.999999999.999999999.999999999rc100",
                      "999999999!999999999.999999999.999999999.999999999.999999999rc1000"),
            "crane": ("1" + "a" * 63, "1" + "a" * 64),
        }
        for eco, (ok, too_long) in cases.items():
            with self.subTest(eco=eco):
                self.assertEqual(len(ok) <= 64, True)
                V.parse(eco, ok)
                if too_long:
                    self.assertEqual(len(too_long), 65)
                    with self.assertRaises(ValueError):
                        V.parse(eco, too_long)

    def test_otherwise_valid_but_over_64_characters(self):
        with self.assertRaises(ValueError):
            V.parse("heron", "999999999!999999999.999999999.999999999.999999999.999999999.post999999999")
        with self.assertRaises(ValueError):
            V.parse("wren", "1.0.0+" + "b" * 59)
        with self.assertRaises(ValueError):
            V.parse("crane", "1.0-" + "r" * 61)

    def test_texts_valid_in_one_ecosystem_need_not_be_valid_in_another(self):
        V.parse("wren", "1.4.0-rc.2")
        for eco in ("plain", "heron"):
            with self.subTest(eco=eco):
                with self.assertRaises(ValueError):
                    V.parse(eco, "1.4.0-rc.2+exp.7")
        V.parse("crane", "1.4.0-rc.2+exp.7")                                # upstream 1.4.0, revision rc.2+exp.7
        V.parse("heron", "1!0.3")
        for eco in ("plain", "wren"):
            with self.assertRaises(ValueError):
                V.parse(eco, "1!0.3")
        V.parse("crane", "2:0.9~rc1-1")
        for eco in ("plain", "wren", "heron"):
            with self.assertRaises(ValueError):
                V.parse(eco, "2:0.9~rc1-1")

    def test_ecosystem_argument_selects_the_order(self):
        self.assertEqual(V.compare("plain", "1.0.0", "1.0.1"), -1)
        self.assertEqual(V.compare("heron", "1.0", "1.0.0"), 0)
        self.assertEqual(V.compare("crane", "1.0", "1.0.0"), -1)         # crane: end of run is older than '.'
        self.assertEqual(V.compare("wren", "1.0.0-rc.1", "1.0.0"), -1)


class Plain(Base):
    eco = "plain"

    def test_valid(self):
        self.valid("0.0.0", "1.2.3", "10.20.30", "999999999.999999999.999999999")

    def test_invalid(self):
        self.invalid("1.2", "1.2.3.4", "01.2.3", "1.02.3", "1.2.03", "1.2.3 ", " 1.2.3", "1.2.3\n", "v1.2.3", "1.2.3-rc1",
                     "1.2.3+b", "1000000000.0.0", "1.2.1000000000", "", "1..3", "-1.0.0", "1.2.x", "\u0661.2.3", "1!1.2.3")

    def test_order(self):
        self.chain("0.0.0", "0.0.1", "0.1.0", "1.0.0", "1.9.0", "1.10.0", "2.0.0", "999999999.0.0")

    def test_no_equal_spellings(self):
        for a, b in (("1.0.0", "1.0.1"), ("1.2.3", "3.2.1")):
            self.assertFalse(V.same("plain", a, b))

    def test_range(self):
        self.inside("1.0.0", "1.0.0", "1.2.0", True)
        self.inside("1.1.9", "1.0.0", "1.2.0", True)
        self.inside("1.2.0", "1.0.0", "1.2.0", False)
        self.inside("0.9.9", "1.0.0", "1.2.0", False)
        self.inside("1.10.0", "1.9.0", None, True)
        self.inside("0.0.0", None, "0.0.1", True)
        self.inside("5.5.5", None, None, True)


class Wren(Base):
    eco = "wren"

    def test_valid(self):
        self.valid("1.4.0", "1.4.0-rc.2", "1.4.0+exp.7", "1.4.0-rc.2+exp.7", "0.0.0", "1.0.0-0", "1.0.0-a-b", "1.0.0-x.y.z",
                   "1.0.0-rc.2-x", "1.0.0--", "1.0.0---.-", "1.0.0-0.0.0", "1.0.0-999999999", "1.0.0-A.Z.a.z.0.9-",
                   "999999999.999999999.999999999-1")

    def test_build_metadata_identifiers_may_have_leading_zeros(self):
        self.valid("1.0.0+001", "1.0.0+0", "1.0.0-rc.1+00.01", "1.0.0+-", "1.0.0+a.b.c-d")

    def test_invalid_core(self):
        self.invalid("1.4", "1.4.0.1", "01.4.0", "1.04.0", "1.4.00", "1000000000.0.0", "1.4.1000000000", "v1.4.0", "1.4.0 ",
                     " 1.4.0", "1.4.0\n", "", "1..0", "1.4.x", "-1.4.0")

    def test_invalid_prerelease(self):
        self.invalid("1.4.0-", "1.4.0-.", "1.4.0-rc.", "1.4.0-.rc", "1.4.0-rc..2", "1.4.0-01", "1.4.0-rc.01", "1.4.0-00",
                     "1.4.0-1000000000", "1.4.0-rc_1", "1.4.0-rc 1", "1.4.0-\u00e9", "1.4.0-rc.1.")

    def test_invalid_build(self):
        self.invalid("1.4.0+", "1.4.0+.", "1.4.0+a.", "1.4.0+.a", "1.4.0+a..b", "1.4.0+a+b", "1.4.0-rc+", "1.4.0+a_b",
                     "1.4.0-rc.2+exp.7+x", "1.4.0+\u00e9")

    def test_core_order_as_plain(self):
        self.chain("0.0.1", "0.1.0", "1.0.0", "1.9.0", "1.10.0", "2.0.0")

    def test_release_is_newer_than_its_prereleases(self):
        self.chain("1.0.0-rc.1", "1.0.0")
        self.chain("1.0.0-z", "1.0.0")
        self.chain("1.9.9", "2.0.0-rc.1", "2.0.0")

    def test_prerelease_order_numeric_is_newer_than_alphanumeric(self):
        self.chain("1.0.0-alpha", "1.0.0-alpha.beta", "1.0.0-alpha.1", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11",
                   "1.0.0-rc.1", "1.0.0")
        self.chain("1.0.0-a", "1.0.0-0")                                   # alphanumeric < numeric
        self.chain("1.0.0-a", "1.0.0-1")
        self.chain("1.0.0-ZZZ", "1.0.0-0")
        self.chain("1.0.0-1", "1.0.0-2", "1.0.0-10", "1.0.0-999999999")

    def test_alphanumeric_identifiers_compare_as_strings(self):
        self.chain("1.0.0-A", "1.0.0-B", "1.0.0-a", "1.0.0-b")             # uppercase before lowercase
        self.chain("1.0.0-alpha", "1.0.0-alpha1", "1.0.0-alpha2", "1.0.0-alphab")
        self.chain("1.0.0-a1", "1.0.0-a10", "1.0.0-a2")                    # string order, not numeric
        self.chain("1.0.0--", "1.0.0-A")               # '-' sorts before letters in strings
        self.chain("1.0.0-1a", "1.0.0-1b")

    def test_shorter_prefix_is_older(self):
        self.chain("1.0.0-a", "1.0.0-a.0", "1.0.0-a.0.0", "1.0.0-a.1")
        self.chain("1.0.0-1", "1.0.0-1.0", "1.0.0-1.0.0")
        self.chain("1.0.0-x.7.z", "1.0.0-x.7.z.1")

    def test_first_difference_decides(self):
        self.chain("1.0.0-1.zzz", "1.0.0-2.a")
        self.chain("1.0.0-a.9", "1.0.0-b.0")
        self.chain("1.0.0-a.b", "1.0.0-a.2")                               # at the second identifier: alnum < numeric

    def test_build_metadata_is_ignored(self):
        self.equal("1.0.0", "1.0.0+a", "1.0.0+b.c", "1.0.0+001")
        self.equal("1.4.0-rc.2", "1.4.0-rc.2+exp.7", "1.4.0-rc.2+other")
        self.chain("1.0.0-rc.1+zzz", "1.0.0-rc.2+aaa")
        self.chain("1.0.0+zzz", "1.0.1+aaa")

    def test_no_other_equal_spellings(self):
        self.chain("1.0.0-rc.1", "1.0.0-rc.2")
        self.assertFalse(V.same("wren", "1.0.0-A", "1.0.0-a"))             # case matters

    def test_range(self):
        self.inside("1.0.0-rc.1", None, "1.0.0", True)                     # pre-release is older than the fix
        self.inside("1.0.0+build", None, "1.0.0", False)                   # same version as fixed
        self.inside("1.0.0", "1.0.0-rc.1", "1.0.1", True)
        self.inside("1.0.0-beta", "1.0.0-rc.1", "1.0.0", False)
        self.inside("1.0.0-rc.1+x", "1.0.0-rc.1+y", None, True)            # build ignored: same as introduced
        self.inside("1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", True)


class Heron(Base):
    eco = "heron"

    def test_valid(self):
        self.valid("2.0", "1.4.2", "1!0.3", "2.0rc1", "2.0.post3", "3.1.dev0", "0!1", "1", "1.2.3.4.5", "2.0a0", "2.0b10",
                   "1!2.0.post0", "0!0", "999999999!999999999", "2.0a999999999", "2.0.dev999999999", "10.0rc0")

    def test_invalid_release_and_epoch(self):
        self.invalid("", "1.2.3.4.5.6", "01.0", "1.01", "00", "2.", ".2", "2..0", "!1.0", "1!", "1!!2", "1!2!3", "!", "-1.0",
                     "1000000000.0", "1.1000000000", "1000000000!1.0", "01!1.0", "v2.0", "2.0 ", " 2.0", "2.0\n", "2,0", "1.x",
                     "1.0.0.0.0.0")

    def test_invalid_suffix(self):
        self.invalid("2.0rc", "2.0.post", "2.0.dev", "2.0a", "2.0b", "2.0c1", "2.0RC1", "2.0-rc1", "2.0.rc1", "2.0post1", "2.0dev1",
                     "2.0.POST1", "2.0rc01", "2.0.post01", "2.0a-1", "2.0rc1.post1", "2.0.post1.dev0", "2.0a1b2", "2.0rc1rc2",
                     "2.0.post1x", "2.0.devx", "2.0.post.1", "2.0rc1000000000", "2.0 rc1", "2.0+local", "2.0.post1+local",
                     "2.0.0.post", "2.0alpha1", "2.0beta1", "2.0.post1.", "2.0rc1 ", "2.0.1.rc")

    def test_epoch_dominates(self):
        self.chain("9999.9999", "1!0.0", "1!0.1", "2!0.0.dev0")
        self.chain("0.1", "1!0.0")

    def test_release_compares_numerically_with_zero_padding(self):
        self.chain("0.9", "1.0", "1.0.1", "1.1", "1.9", "1.10", "2.0", "10.0")
        self.chain("1.0.0.0.1", "1.0.0.1", "1.0.1")
        self.equal("2.0", "2.0.0", "2.0.0.0", "2.0.0.0.0")
        self.equal("1", "1.0", "1.0.0.0.0")
        self.equal("1.4", "1.4.0")
        self.equal("0", "0.0", "0.0.0.0.0")

    def test_epoch_zero_is_absent_epoch(self):
        self.equal("2.0", "0!2.0", "0!2.0.0")
        self.equal("2.0rc1", "0!2.0rc1")

    def test_suffix_order(self):
        self.chain("2.0.dev0", "2.0a0", "2.0a1", "2.0a10", "2.0b0", "2.0b1", "2.0rc0", "2.0rc1", "2.0rc2", "2.0rc10", "2.0",
                   "2.0.post0", "2.0.post1", "2.0.post10")

    def test_suffix_numbers_compare_as_numbers(self):
        self.chain("1.0a2", "1.0a10")
        self.chain("1.0.dev9", "1.0.dev10")
        self.chain("1.0.post9", "1.0.post10")
        self.chain("1.0rc999999998", "1.0rc999999999")

    def test_release_dominates_the_suffix(self):
        self.chain("1.9.post99", "1.10.dev0")
        self.chain("2.0.post9", "2.0.1.dev0")
        self.chain("2.0rc5", "2.0.1a0")
        self.chain("1!0.1.dev0", "1!0.1")

    def test_suffix_with_padded_release(self):
        self.equal("2.0rc1", "2.0.0rc1", "2.0.0.0.0rc1")
        self.equal("2.0.post3", "2.0.0.post3")
        self.equal("3.1.dev0", "3.1.0.dev0")
        self.chain("2.0.0.dev0", "2.0.0a0")
        self.assertFalse(V.same("heron", "2.0a1", "2.0b1"))
        self.assertFalse(V.same("heron", "2.0.post0", "2.0"))
        self.assertFalse(V.same("heron", "2.0.dev0", "2.0a0"))

    def test_range(self):
        self.inside("1.0.0", "1.0", "2.0", True)                           # 1.0.0 is the same version as introduced
        self.inside("2.0.0", "1.0", "2.0", False)                          # same version as fixed
        self.inside("1.9.9.9", "1.0", "2.0", True)
        self.inside("2.0rc1", None, "2.0", True)                           # older than the fix
        self.inside("2.0.post1", None, "2.0", False)
        self.inside("2.0.dev0", "2.0a0", None, False)
        self.inside("1!0.1", "5.0", None, True)
        self.inside("5.0", None, "1!0.0", True)


class Crane(Base):
    eco = "crane"

    def test_valid(self):
        self.valid("1.2", "1.2-3", "2:0.9~rc1-1", "1.10+dfsg.1", "0", "1", "1a", "1~", "007", "1.000000001",
                   "0:1.0", "1-a", "1-~", "1-.", "1-+x", "1.2-0", "1.2-00", "999999999:1", "1:2", "1.0-1.0",
                   "1.A-Z", "1+", "1.", "1.~", "9~~", "123456789.123456789-123456789", "000000001-000000001")

    def test_invalid(self):
        self.invalid("", "a1", ".1", "-1", "~1", "+1", "1.2-", "1:", ":1", ":a", "1:a", "x:1.0", "01:1.0", "1000000000:1.0",
                     "1.2-3-4", "1--3", "1_2", "1.2 ", " 1.2", "1.2\n", "1:2:3", "1.2-3\n", "1.2:3", "1 2", "1.0\u00e9", "1/2",
                     "-", ":", "1.0000000000", "1-1234567890", "1.1234567890a", "1a1234567890", "1:1.0-", "1:1.0-2-3", "1.2,3")

    def test_digit_runs_are_at_most_nine_digits_leading_zeros_allowed(self):
        self.valid("000000001", "123456789", "1.000000001", "1-000000001", "1.0.0.0.0.0.0.0.0.0.0")
        self.invalid("0000000001", "1234567890", "1.0000000001", "1-0000000001", "1a0000000001")

    def test_numeric_runs_compare_as_numbers(self):
        self.chain("1.2", "1.9", "1.10", "1.100")
        self.chain("1.9", "2", "10")
        self.equal("1.01", "1.1", "1.001", "01.1")
        self.equal("007", "7")
        self.equal("1.0", "1.00", "1.000")

    def test_epoch_dominates_and_zero_is_absent(self):
        self.chain("9999.9", "1:0.1", "2:0.0")
        self.equal("1.0", "0:1.0")
        self.equal("1.0-1", "0:1.0-1")

    def test_tilde_older_than_end_older_than_letters_older_than_dot_older_than_plus(self):
        self.chain("1.0~", "1.0", "1.0a", "1.0.", "1.0+")
        self.chain("1.0~~", "1.0~", "1.0~a", "1.0")
        self.chain("1.0~rc1", "1.0~rc2", "1.0~rc10", "1.0")
        self.chain("1.0~beta", "1.0~rc", "1.0")
        self.chain("1~", "1")
        self.chain("1", "1.", "1+")
        self.chain("1.0", "1.0a", "1.0b", "1.0.")

    def test_letters_compare_as_strings(self):
        self.chain("1.0A", "1.0B", "1.0a", "1.0ab", "1.0b")
        self.chain("1.0a", "1.0aa", "1.0ab", "1.0b")
        self.chain("1.0Z", "1.0a")                                         # uppercase before lowercase
        self.chain("1.0rc", "1.0rd")

    def test_non_digit_runs_compare_character_by_character(self):
        self.chain("1.0a~", "1.0a")                                        # '~' older than end
        self.chain("1.0a", "1.0a.", "1.0a+")
        self.chain("1.0a+", "1.0a+.")                                      # longer is newer once the common part ends
        self.chain("1.0.a", "1.0.b", "1.0..")                              # letters older than '.'
        self.chain("1.0.~", "1.0.")
        self.chain("1.0+a", "1.0++")

    def test_alternating_runs_not_whole_string_compare(self):
        self.chain("1.0.1", "1.0.10", "1.0.11")
        self.chain("1a2", "1a10", "1b1")
        self.chain("1a9", "1b0")

    def test_shorter_dotted_forms_are_not_equal_to_padded_ones(self):
        self.chain("1.0", "1.0.0")                                         # end of run is older than '.'
        self.chain("1", "1.0")
        self.chain("1.0.0", "1.0.0.0")

    def test_empty_digit_run_is_zero(self):
        self.equal("1a", "1a0", "1a00")
        self.equal("1.a", "1.a0")
        self.chain("1a", "1a1")

    def test_revision(self):
        self.equal("1.2", "1.2-0", "1.2-00", "1.2-000000000", "0:1.2-0")
        self.chain("1.2", "1.2-1", "1.2-2", "1.2-9", "1.2-10")
        self.chain("1.2-3", "1.2-4")
        self.chain("1.2-9", "1.3")                                         # upstream decides first
        self.chain("1.2-99", "1.2.1")
        self.chain("1.2-~x", "1.2", "1.2-a")                               # revision 0 is "0": '~x' older, letters newer
        self.chain("1.2-1", "1.2-1a", "1.2-1b", "1.2-1.", "1.2-1+")
        self.chain("1.2-1~rc", "1.2-1")

    def test_epoch_then_upstream_then_revision(self):
        self.chain("1:0.1-9", "2:0.0-0")
        self.chain("1:1.0-9", "1:1.1-0")
        self.chain("0.9-9", "1:0.1")
        self.equal("1.10+dfsg.1-0", "1.10+dfsg.1", "0:1.10+dfsg.1")
        self.chain("1.10+dfsg.1", "1.10+dfsg.2")
        self.chain("2:0.9~rc1-1", "2:0.9-0")

    def test_range(self):
        self.inside("1.0", "1.0-0", "1.1", True)
        self.inside("1.1-0", "1.0", "1.1", False)                          # same version as fixed
        self.inside("1.0~rc1", None, "1.0", True)
        self.inside("1.0+dfsg", "1.0", None, True)
        self.inside("1:0.1", "5.0", None, True)
        self.inside("1.10", "1.9", "1.11", True)
        self.inside("1.01", "1.1", "1.2", True)


if __name__ == "__main__":
    unittest.main()
