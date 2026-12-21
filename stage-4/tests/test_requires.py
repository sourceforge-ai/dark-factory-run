"""Stage 3, item H1 (verifier): `requires` on releases (T1, T2), HTTP black-box.

Run: cd stage-3 && python -m unittest tests.test_requires
"""
import unittest

from tests.helpers import FEED, OPS, SCANNER, T1, ServerCase

# a requirement range valid in each ecosystem: (lower, upper) with lower older than upper
RANGES = {
    "plain": ("1.2.0", "2.0.0"),
    "wren": ("1.2.0-rc.1", "2.0.0"),
    "heron": ("1.2", "2!0"),
    "crane": ("1.2-3", "2:0.9~rc1-1"),
}
ECOS = ("plain", "wren", "heron", "crane")


def req(package="libz", introduced="1.0.0", fixed="2.0.0"):
    return {"package": package, "range": {"introduced": introduced, "fixed": fixed}}


class Req(ServerCase):
    def rel(self, package="app", version="1.0.0", day=0, requires=None, eco=None, key=None):
        body = {"package": package, "version": version, "day": day}
        if eco is not None:
            body["ecosystem"] = eco
        if requires is not None:
            body["requires"] = requires
        return self.post("/releases", FEED, body, key)

    def ok(self, resp):
        self.assertEqual(resp[0], 201, resp[1])
        return resp[1]["release"]

    def bad(self, resp):
        self.assertErr(resp, 422, "validation_failed")


class Shape(Req):
    def test_T1_release_without_requires_shows_empty_list(self):
        r = self.ok(self.rel())
        self.assertEqual(r, {"ecosystem": "plain", "package": "app", "version": "1.0.0", "day": 0, "requires": []})

    def test_T1_empty_list_is_accepted_and_shown(self):
        self.assertEqual(self.ok(self.rel(requires=[]))["requires"], [])

    def test_T1_requires_shown_as_written_in_given_order(self):
        reqs = [req("zlib", "1.0.0", "1.5.0"), req("alib", None, "3.0.0"), req("mlib", "0.1.0", None),
                req("nlib", None, None)]
        r = self.ok(self.rel(requires=reqs))
        self.assertEqual(r["requires"], reqs)

    def test_T1_whole_record_with_requires(self):
        r = self.ok(self.rel(version="2.1.0", day=3, eco="wren", requires=[req("libz", "1.2.0", "2.0.0")]))
        self.assertEqual(r, {"ecosystem": "wren", "package": "app", "version": "2.1.0", "day": 3,
                             "requires": [{"package": "libz", "range": {"introduced": "1.2.0", "fixed": "2.0.0"}}]})

    def test_T1_response_is_201_with_release_key_only(self):
        st, body = self.rel(requires=[req()])
        self.assertEqual(st, 201)
        self.assertEqual(list(body), ["release"])

    def test_T1_version_text_in_ranges_kept_as_written_per_ecosystem(self):
        for eco in ECOS:
            lo, hi = RANGES[eco]
            with self.subTest(eco=eco):
                r = self.ok(self.rel(package="app-" + eco, eco=eco, requires=[req("libz", lo, hi)]))
                self.assertEqual(r["requires"], [{"package": "libz", "range": {"introduced": lo, "fixed": hi}}])

    def test_T1_release_text_and_requires_text_are_independent(self):
        r = self.ok(self.rel(eco="heron", version="2.0.0", requires=[req("libz", "1.0.0", "2.0")]))
        self.assertEqual((r["version"], r["requires"][0]["range"]), ("2.0.0", {"introduced": "1.0.0", "fixed": "2.0"}))

    def test_T1_null_bounds_are_kept(self):
        r = self.ok(self.rel(requires=[req("libz", None, None)]))
        self.assertEqual(r["requires"], [{"package": "libz", "range": {"introduced": None, "fixed": None}}])

    def test_T1_exactly_ten_requirements_ok(self):
        reqs = [req("lib%d" % i) for i in range(10)]
        self.assertEqual(self.ok(self.rel(requires=reqs))["requires"], reqs)

    def test_T1_eleven_requirements_refused(self):
        self.bad(self.rel(requires=[req("lib%d" % i) for i in range(11)]))

    def test_T1_requirement_on_a_package_without_releases_is_fine(self):
        self.assertEqual(self.get("/deployments/d1", OPS)[0], 200)
        r = self.ok(self.rel(requires=[req("never-released", "1.0.0", "2.0.0")]))
        self.assertEqual(r["requires"][0]["package"], "never-released")

    def test_T1_requirement_on_a_package_with_releases_is_fine(self):
        self.ok(self.rel("libz", "1.0.0"))
        self.assertEqual(len(self.ok(self.rel("app", "1.0.0", requires=[req("libz")]))["requires"]), 1)

    def test_T1_requirement_range_need_not_contain_any_release(self):
        self.ok(self.rel("libz", "1.0.0"))
        self.ok(self.rel("app", "1.0.0", requires=[req("libz", "5.0.0", "6.0.0")]))

    def test_T1_requirement_is_not_in_a_different_ecosystem(self):
        # the required package is the same name in the release's own ecosystem, shown without an ecosystem field
        r = self.ok(self.rel(eco="crane", requires=[req("libz", "1.0", "2.0")]))
        self.assertNotIn("ecosystem", r["requires"][0])

    def test_T1_same_requires_on_different_releases(self):
        reqs = [req("libz", "1.0.0", "2.0.0")]
        self.ok(self.rel("app", "1.0.0", requires=reqs))
        self.ok(self.rel("app", "1.1.0", requires=reqs))
        self.ok(self.rel("other", "1.0.0", requires=reqs))

    def test_T1_requires_is_per_release_of_the_same_package(self):
        self.ok(self.rel("app", "1.0.0", requires=[req("libz")]))
        self.assertEqual(self.ok(self.rel("app", "1.1.0"))["requires"], [])

    def test_T1_release_with_requires_can_be_scanned_and_yanked(self):
        self.ok(self.rel("app", "1.0.0", requires=[req("libz")]))
        st, body = self.post("/deployments/d1/scans", SCANNER, {"day": 0, "packages": [{"package": "app", "version": "1.0.0"}]})
        self.assertEqual(st, 200, body)
        st, body = self.post("/yanks", FEED, {"package": "app", "version": "1.0.0", "day": 0})
        self.assertEqual(st, 200, body)


class Refusals(Req):
    def test_T1_not_a_list(self):
        for v in ({}, {"package": "libz", "range": {"introduced": None, "fixed": None}}, "libz", 3, True, 1.5):
            with self.subTest(v=v):
                self.bad(self.rel(requires=v))

    def test_T1_null_is_not_a_list(self):
        body = {"package": "app", "version": "1.0.0", "day": 0, "requires": None}
        st, resp = self.post("/releases", FEED, body)
        self.assertIn(st, (201, 422), resp)  # null may be read as absent; if accepted the record shows []
        if st == 201:
            self.assertEqual(resp["release"]["requires"], [])

    def test_T1_element_not_an_object(self):
        for v in ("libz", 3, None, [], [["libz"]], True):
            with self.subTest(v=v):
                self.bad(self.rel(requires=[v]))

    def test_T1_missing_fields(self):
        self.bad(self.rel(requires=[{"package": "libz"}]))
        self.bad(self.rel(requires=[{"range": {"introduced": None, "fixed": None}}]))
        self.bad(self.rel(requires=[{}]))

    def test_T1_unknown_fields_in_a_requirement(self):
        r = req()
        r["extra"] = 1
        self.bad(self.rel(requires=[r]))
        r = req()
        r["ecosystem"] = "plain"
        self.bad(self.rel(requires=[r]))
        r = req()
        r["version"] = "1.0.0"
        self.bad(self.rel(requires=[r]))

    def test_T1_unknown_field_in_a_range(self):
        r = req()
        r["range"]["extra"] = 1
        self.bad(self.rel(requires=[r]))

    def test_T1_range_must_be_an_object(self):
        for v in ("1.0.0", [{"introduced": None, "fixed": None}], None, 3):
            with self.subTest(v=v):
                self.bad(self.rel(requires=[{"package": "libz", "range": v}]))

    def test_T1_plural_ranges_is_not_a_field(self):
        self.bad(self.rel(requires=[{"package": "libz", "ranges": [{"introduced": None, "fixed": None}]}]))

    def test_T1_unknown_field_on_the_release_still_refused(self):
        body = {"package": "app", "version": "1.0.0", "day": 0, "requires": [], "require": []}
        self.bad(self.post("/releases", FEED, body))

    def test_T1_package_name_grammar(self):
        for name in ("", "Libz", "lib z", "-libz", "libz!", "a" * 65, "lib/z", "lib_z", " libz", "libz ", 7, None, ["libz"]):
            with self.subTest(name=name):
                self.bad(self.rel(requires=[{"package": name, "range": {"introduced": None, "fixed": None}}]))

    def test_T1_package_name_edges_accepted(self):
        for name in ("a", "0", "a" * 64, "a-b-0", "9lib"):
            with self.subTest(name=name):
                self.ok(self.rel("app-" + str(len(name)) + name[:3], requires=[req(name)]))

    def test_T1_own_package_refused(self):
        self.bad(self.rel("app", requires=[req("app")]))
        self.bad(self.rel("app", requires=[req("libz"), req("app")]))
        self.bad(self.rel("app", eco="wren", version="1.0.0", requires=[req("app", "1.0.0", "2.0.0")]))

    def test_T1_own_package_refused_whatever_the_range(self):
        self.bad(self.rel("app", requires=[req("app", None, None)]))
        self.bad(self.rel("app", version="3.0.0", requires=[req("app", "9.0.0", "9.1.0")]))

    def test_T1_package_listed_twice_refused(self):
        self.bad(self.rel(requires=[req("libz"), req("libz")]))
        self.bad(self.rel(requires=[req("libz", "1.0.0", "2.0.0"), req("libz", "3.0.0", "4.0.0")]))
        self.bad(self.rel(requires=[req("libz", None, None), req("other"), req("libz", "1.0.0", "1.1.0")]))

    def test_T1_same_name_not_a_repeat_across_releases(self):
        self.ok(self.rel("app", "1.0.0", requires=[req("libz")]))
        self.ok(self.rel("app", "1.1.0", requires=[req("libz")]))

    def test_T1_repeat_of_a_requirement_among_ten_refused(self):
        reqs = [req("lib%d" % i) for i in range(9)] + [req("lib0")]
        self.bad(self.rel(requires=reqs))

    def test_T1_introduced_must_be_older_than_fixed(self):
        self.bad(self.rel(requires=[req("libz", "2.0.0", "1.0.0")]))

    def test_T1_introduced_equal_to_fixed_refused(self):
        self.bad(self.rel(requires=[req("libz", "1.0.0", "1.0.0")]))

    def test_T1_same_version_bounds_refused_in_each_ecosystem(self):
        pairs = {"heron": ("2.0", "2.0.0"), "crane": ("1.2", "1.2-0"), "wren": ("1.0.0+a", "1.0.0+b"),
                 "plain": ("1.0.0", "1.0.0")}
        for eco, (a, b) in pairs.items():
            with self.subTest(eco=eco):
                self.bad(self.rel("app-" + eco, eco=eco, requires=[req("libz", a, b)]))
                self.bad(self.rel("app-" + eco, eco=eco, requires=[req("libz", b, a)]))

    def test_T1_order_is_the_ecosystems_not_text_order(self):
        # as text "1.10" < "1.9", as heron versions 1.10 is newer than 1.9
        self.ok(self.rel("a1", eco="heron", requires=[req("libz", "1.9", "1.10")]))
        self.bad(self.rel("a2", eco="heron", requires=[req("libz", "1.10", "1.9")]))
        # wren pre-release is older than the release
        self.ok(self.rel("a3", eco="wren", requires=[req("libz", "1.0.0-rc.1", "1.0.0")]))
        self.bad(self.rel("a4", eco="wren", requires=[req("libz", "1.0.0", "1.0.0-rc.1")]))
        # heron epoch dominates
        self.ok(self.rel("a5", eco="heron", requires=[req("libz", "9.9", "1!0.1")]))
        self.bad(self.rel("a6", eco="heron", requires=[req("libz", "1!0.1", "9.9")]))
        # crane tilde is older than the end of the part
        self.ok(self.rel("a7", eco="crane", requires=[req("libz", "1.0~rc1", "1.0")]))
        self.bad(self.rel("a8", eco="crane", requires=[req("libz", "1.0", "1.0~rc1")]))

    def test_T1_open_ended_bounds_need_no_order(self):
        self.ok(self.rel("a1", requires=[req("libz", "9.0.0", None)]))
        self.ok(self.rel("a2", requires=[req("libz", None, "0.0.1")]))

    def test_T1_invalid_version_text_per_ecosystem(self):
        bad = {"plain": ("1.0", "1.0.0-rc1", "01.0.0", "v1.0.0", "1.0.0.0", "", "1.2.3 "),
               "wren": ("1.0", "1.0.0-", "1.0.0+", "1.0.0-01", "1.0.0-a..b", "1.0.0_x"),
               "heron": ("", "1.", "1.2.3.4.5.6", "2.0rc", "2.0.post", "1!", "!1", "2.0-1"),
               "crane": ("", "a1", "1.2-", "1.2-3-4", "1:", ":1", "1 2", "1.2_3")}
        for eco, texts in bad.items():
            for t in texts:
                with self.subTest(eco=eco, text=t):
                    self.bad(self.rel("app-" + eco, eco=eco, requires=[req("libz", t, None)]))
                    self.bad(self.rel("app-" + eco, eco=eco, requires=[req("libz", None, t)]))

    def test_T1_version_text_valid_elsewhere_but_not_in_this_ecosystem(self):
        # a heron-shaped version in a plain release's requirement, and the reverse
        self.bad(self.rel("a1", eco="plain", requires=[req("libz", "1.2", None)]))
        self.ok(self.rel("a2", eco="heron", requires=[req("libz", "1.2", None)]))
        self.bad(self.rel("a3", eco="wren", requires=[req("libz", "1!2", None)]))
        self.bad(self.rel("a4", eco="plain", requires=[req("libz", "1:2.0.0", None)]))

    def test_T1_bound_longer_than_64_characters_refused(self):
        self.bad(self.rel(eco="crane", requires=[req("libz", "1." + "0" * 70, None)]))
        self.bad(self.rel(eco="wren", requires=[req("libz", None, "1.0.0-" + "a" * 70)]))
        self.ok(self.rel("a1", eco="crane", requires=[req("libz", "1." + "a" * 62, None)]))

    def test_T1_bound_wrong_type(self):
        for v in (1, 1.5, True, [], {}, ["1.0.0"]):
            with self.subTest(v=v):
                self.bad(self.rel(requires=[req("libz", v, None)]))
                self.bad(self.rel(requires=[req("libz", None, v)]))

    def test_T1_a_refused_release_releases_nothing(self):
        self.bad(self.rel("app", "1.0.0", requires=[req("app")]))
        self.assertEqual(self.ok(self.rel("app", "1.0.0"))["requires"], [])

    def test_T1_a_refusal_does_not_raise_the_day(self):
        self.bad(self.rel("app", "1.0.0", day=50, requires=[req("app")]))
        self.assertEqual(self.rel("app", "1.0.0", day=2)[0], 201)

    def test_T1_validation_before_stale_time(self):
        self.ok(self.rel("app", "1.0.0", day=9))
        self.bad(self.rel("app", "1.1.0", day=1, requires=[req("app")]))

    def test_T1_stale_time_with_valid_requires(self):
        self.ok(self.rel("app", "1.0.0", day=9))
        self.assertErr(self.rel("app", "1.1.0", day=1, requires=[req("libz")]), 409, "stale_time")

    def test_T1_refusals_for_other_callers_unchanged(self):
        for tok in (OPS, SCANNER, T1):
            with self.subTest(tok=tok):
                st, body = self.post("/releases", tok, {"package": "app", "version": "1.0.0", "day": 0, "requires": []})
                self.assertEqual((st, body["error"]["code"]), (403, "forbidden"))
        st, body = self.post("/releases", "nope", {"package": "app", "version": "1.0.0", "day": 0, "requires": []})
        self.assertEqual((st, body["error"]["code"]), (401, "unauthenticated"))


class Duplicates(Req):
    def test_T1_same_version_again_is_409_already_released(self):
        self.ok(self.rel("app", "1.0.0", requires=[req("libz")]))
        self.assertErr(self.rel("app", "1.0.0", requires=[req("libz")]), 409, "already_released")

    def test_T1_same_version_again_with_other_requires_is_409(self):
        self.ok(self.rel("app", "1.0.0", requires=[req("libz")]))
        self.assertErr(self.rel("app", "1.0.0", requires=[req("other")]), 409, "already_released")
        self.assertErr(self.rel("app", "1.0.0"), 409, "already_released")

    def test_T1_release_without_requires_then_with_is_409(self):
        self.ok(self.rel("app", "1.0.0"))
        self.assertErr(self.rel("app", "1.0.0", requires=[req("libz")]), 409, "already_released")

    def test_T1_same_version_other_spelling_is_409_in_each_ecosystem(self):
        pairs = {"heron": ("2.0", "2.0.0"), "crane": ("1.2", "1.2-0"), "wren": ("1.0.0", "1.0.0+x")}
        for eco, (a, b) in pairs.items():
            with self.subTest(eco=eco):
                self.ok(self.rel("app-" + eco, a, eco=eco, requires=[req("libz", "1.0", "2.0") if eco != "wren" else req("libz")]))
                self.assertErr(self.rel("app-" + eco, b, eco=eco, requires=[]), 409, "already_released")

    def test_T1_refusal_first_422_then_409(self):
        self.ok(self.rel("app", "1.0.0"))
        self.bad(self.rel("app", "1.0.0", requires=[req("app")]))

    def test_T1_duplicate_does_not_change_the_record_of_the_first(self):
        first = self.ok(self.rel("app", "1.0.0", requires=[req("libz")]))
        self.rel("app", "1.0.0", requires=[req("other")])
        self.assertEqual(first["requires"][0]["package"], "libz")
        # the first release is still the one scanned (a scan names it by version only)
        st, body = self.post("/deployments/d1/scans", SCANNER, {"day": 0, "packages": [{"package": "app", "version": "1.0.0"}]})
        self.assertEqual(st, 200, body)

    def test_T1_different_ecosystems_are_different_packages_with_own_requires(self):
        self.ok(self.rel("app", "1.0.0", eco="wren", requires=[req("libz")]))
        self.assertEqual(self.ok(self.rel("app", "1.0.0", eco="crane", requires=[req("libz", "1.0", "2.0")]))["ecosystem"], "crane")
        self.assertEqual(self.ok(self.rel("app", "1.0.0"))["requires"], [])


class Retries(Req):
    def test_T1_same_key_same_body_replays_exactly(self):
        reqs = [req("libz", "1.2.0", "2.0.0")]
        first = self.rel("app", "1.0.0", requires=reqs, key="r1")
        self.assertEqual(first[0], 201)
        self.assertEqual(self.rel("app", "1.0.0", requires=reqs, key="r1"), first)

    def test_T1_same_key_other_requires_is_key_reuse(self):
        self.ok(self.rel("app", "1.0.0", requires=[req("libz")], key="r1"))
        self.assertErr(self.rel("app", "1.0.0", requires=[req("other")], key="r1"), 409, "idempotency_key_reuse")

    def test_T1_same_key_requires_added_is_key_reuse(self):
        self.ok(self.rel("app", "1.0.0", key="r1"))
        self.assertErr(self.rel("app", "1.0.0", requires=[], key="r1"), 409, "idempotency_key_reuse")

    def test_T1_same_key_requires_order_changed_is_key_reuse(self):
        a, b = req("liba"), req("libb")
        self.ok(self.rel("app", "1.0.0", requires=[a, b], key="r1"))
        self.assertErr(self.rel("app", "1.0.0", requires=[b, a], key="r1"), 409, "idempotency_key_reuse")

    def test_T1_a_refusal_is_replayed_too(self):
        first = self.rel("app", "1.0.0", requires=[req("app")], key="r1")
        self.bad(first)
        self.assertEqual(self.rel("app", "1.0.0", requires=[req("app")], key="r1"), first)

    def test_T1_replay_before_stale_time(self):
        first = self.rel("app", "1.0.0", day=1, requires=[req("libz")], key="r1")
        self.ok(self.rel("app", "1.1.0", day=7))
        self.assertEqual(self.rel("app", "1.0.0", day=1, requires=[req("libz")], key="r1"), first)

    def test_T1_replay_does_not_release_twice(self):
        for _ in range(3):
            self.assertEqual(self.rel("app", "1.0.0", requires=[req("libz")], key="r1")[0], 201)
        self.assertErr(self.rel("app", "1.0.0", requires=[req("libz")], key="r2"), 409, "already_released")


class AcrossRestartAndExport(unittest.TestCase):
    def test_T1_requires_survive_kill_and_export(self):
        import shutil
        import tempfile
        from tests.helpers import Server
        d = tempfile.mkdtemp(prefix="exposure-req-")
        self.addCleanup(shutil.rmtree, d, True)
        srv = Server(d).start()
        self.addCleanup(srv.kill)
        srv.reset()
        reqs = [req("libz", "1.2.0-rc.1", "2.0.0")]
        first = srv.request("POST", "/releases", FEED, {"ecosystem": "wren", "package": "app", "version": "2.1.0",
                                                         "day": 3, "requires": reqs}, key="rk1")
        self.assertEqual(first[0], 201, first)
        srv.kill()
        srv = Server(d).start()
        self.addCleanup(srv.kill)
        again = srv.request("POST", "/releases", FEED, {"ecosystem": "wren", "package": "app", "version": "2.1.0",
                                                         "day": 3, "requires": reqs}, key="rk1")
        self.assertEqual(again, first)
        st, body = srv.post("/releases", FEED, {"ecosystem": "wren", "package": "app", "version": "2.1.0", "day": 3})
        self.assertEqual((st, body["error"]["code"]), (409, "already_released"))
        st, doc = srv.request("GET", "/_test/export", timeout=10)
        self.assertEqual(st, 200)
        other = Server().start()
        self.addCleanup(other.stop)
        self.assertEqual(other.request("POST", "/_test/import", body=doc, timeout=10)[0], 204)
        again = other.request("POST", "/releases", FEED, {"ecosystem": "wren", "package": "app", "version": "2.1.0",
                                                           "day": 3, "requires": reqs}, key="rk1")
        self.assertEqual(again, first)
        st, body = other.post("/releases", FEED, {"ecosystem": "wren", "package": "app", "version": "2.1.0", "day": 3,
                                                  "requires": []})
        self.assertEqual((st, body["error"]["code"]), (409, "already_released"))


if __name__ == "__main__":
    unittest.main()
