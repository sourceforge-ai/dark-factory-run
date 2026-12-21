"""Stage 2, item B (verifier): ecosystems on the wire (S1-S4, S6, S7, S19).

Black-box HTTP tests through tests/helpers.py. The `ecosystem` field, package identity,
ordering, the exposures filter, same-version equivalence, text kept as written.
The version grammar and order of each ecosystem is item A (unit tests); here versions only appear
where the HTTP surface depends on them.
Run: cd stage-2 && python -m unittest tests.test_ecosystems
"""
import unittest

from tests.helpers import FEED, OPS, SCANNER, T1, T2, ServerCase

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
ANY = [{"introduced": None, "fixed": None}]


class EcoCase(ServerCase):
    def rel(self, eco, package, version, day=0, key=None):
        body = {"package": package, "version": version, "day": day}
        if eco is not None:
            body["ecosystem"] = eco
        return self.post("/releases", FEED, body, key)

    def adv(self, aid, eco, package, ranges=None, severity=75, likelihood=100, day=0):
        body = {"advisory_id": aid, "package": package, "severity": severity, "likelihood": likelihood,
                "ranges": ranges if ranges is not None else ANY, "day": day}
        if eco is not None:
            body["ecosystem"] = eco
        return self.post("/advisories", FEED, body)

    def sc(self, dep, entries, day=0, key=None):
        pk = []
        for e in entries:
            eco, package, version = e
            item = {"package": package, "version": version}
            if eco is not None:
                item["ecosystem"] = eco
            pk.append(item)
        return self.post("/deployments/%s/scans" % dep, SCANNER, {"day": day, "packages": pk}, key)

    def dep(self, dep="d1", token=OPS):
        st, body = self.get("/deployments/" + dep, token)
        self.assertEqual(st, 200, body)
        return body["deployment"]

    def exps(self, query="", token=OPS):
        st, body = self.get("/exposures" + query, token)
        self.assertEqual(st, 200, body)
        return body["exposures"]

    def ok(self, resp, status):
        self.assertEqual(resp[0], status, resp[1])
        return resp[1]

    def ids(self, query="", token=OPS):
        return [(e["deployment_id"], e["advisory_id"]) for e in self.exps(query, token)]

    def bad(self, resp):
        self.assertErr(resp, 422, "validation_failed")


class EcosystemField(EcoCase):
    def test_S1_default_is_plain_and_every_record_carries_it(self):
        self.assertEqual(self.rel(None, "libz", "1.0.0", day=1),
                         (201, {"release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 1, "requires": []}}))
        st, body = self.adv("A1", None, "libz", [{"introduced": None, "fixed": "1.2.0"}], day=2)
        self.assertEqual((st, body["advisory"]["ecosystem"], body["advisory"]["package"]), (201, "plain", "libz"))
        self.assertEqual(self.get("/advisories/A1", OPS)[1]["advisory"]["ecosystem"], "plain")
        st, body = self.post("/advisories/A1/exploited", FEED, {"day": 3})
        self.assertEqual((st, body["advisory"]["ecosystem"]), (200, "plain"))
        st, body = self.sc("d1", [(None, "libz", "1.0.0")], day=3)
        self.assertEqual((st, body["deployment"]["packages"]),
                         (200, [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]))
        self.assertEqual(self.dep()["packages"], [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])
        e = self.exps()[0]
        self.assertEqual((e["ecosystem"], e["package"], e["version"], e["deployment_id"], e["advisory_id"]),
                         ("plain", "libz", "1.0.0", "d1", "A1"))

    def test_S1_explicit_plain_is_the_same_package_as_no_ecosystem(self):
        self.assertEqual(self.rel(None, "libz", "1.0.0")[0], 201)
        self.assertErr(self.rel("plain", "libz", "1.0.0"), 409, "already_released")
        self.assertEqual(self.rel("plain", "libz", "1.1.0")[0], 201)
        self.assertErr(self.rel(None, "libz", "1.1.0"), 409, "already_released")

    def test_S1_every_ecosystem_accepted_on_every_surface(self):
        for i, eco in enumerate(ECOSYSTEMS):
            with self.subTest(eco=eco):
                st, body = self.rel(eco, "libz", "1.0.0")
                self.assertEqual((st, body["release"]["ecosystem"]), (201, eco))
                st, body = self.adv("A%d" % i, eco, "libz", [{"introduced": None, "fixed": "1.2.0"}])
                self.assertEqual((st, body["advisory"]["ecosystem"]), (201, eco))
                self.assertEqual(self.sc("d%d" % (1 + i % 3), [(eco, "libz", "1.0.0")])[0], 200)

    def test_S1_unknown_or_non_string_ecosystem_422_on_every_surface(self):
        self.rel("plain", "libz", "1.0.0")
        for eco in ("pip", "npm", "", "Wren", "PLAIN", " plain", "plain ", "wren\n", 1, None, True, ["wren"], {"e": 1}):
            with self.subTest(eco=eco):
                self.bad(self.post("/releases", FEED, {"ecosystem": eco, "package": "libz", "version": "9.0.0", "day": 0}))
                self.bad(self.post("/advisories", FEED, {"advisory_id": "AX", "ecosystem": eco, "package": "libz",
                                                         "ranges": ANY, "severity": 1, "likelihood": 1, "day": 0}))
                self.bad(self.post("/deployments/d1/scans", SCANNER, {"day": 0, "packages": [
                    {"ecosystem": eco, "package": "libz", "version": "1.0.0"}]}))
                self.bad(self.post("/yanks", FEED, {"ecosystem": eco, "package": "libz", "version": "1.0.0", "day": 0}))
        self.assertEqual(self.get("/advisories/AX", OPS)[0], 404)
        self.assertEqual(self.get("/summary", OPS)[1]["day"], 0)

    def test_S1_ecosystem_is_part_of_the_strict_body(self):
        # still an unknown field on endpoints that do not take it
        self.bad(self.post("/plans", OPS, {"day": 0, "slots": 1, "ecosystem": "plain"}))
        self.bad(self.post("/deployments/d1/changes", OPS, {"day": 0, "criticality": 2, "ecosystem": "plain"}))
        self.adv("A1", None, "libz")
        self.bad(self.post("/advisories/A1/exploited", FEED, {"day": 0, "ecosystem": "plain"}))

    def test_S1_refused_ecosystem_changes_nothing(self):
        self.bad(self.post("/releases", FEED, {"ecosystem": "pip", "package": "libz", "version": "1.0.0", "day": 7}))
        self.assertEqual(self.get("/summary", OPS)[1]["day"], 0)
        self.assertEqual(self.rel("plain", "libz", "1.0.0")[0], 201)


class PackageIdentity(EcoCase):
    def test_S1_same_name_in_two_ecosystems_are_two_packages(self):
        for eco in ("wren", "crane", "plain"):
            self.assertEqual(self.rel(eco, "libz", "1.0.0")[0], 201)
        self.assertErr(self.rel("wren", "libz", "1.0.0"), 409, "already_released")
        self.assertErr(self.rel("crane", "libz", "1.0.0"), 409, "already_released")

    def test_S1_a_release_in_one_ecosystem_is_unknown_in_another(self):
        self.rel("wren", "libz", "1.0.0")
        self.assertErr(self.sc("d1", [("crane", "libz", "1.0.0")]), 409, "unknown_release")
        self.assertErr(self.sc("d1", [(None, "libz", "1.0.0")]), 409, "unknown_release")
        self.assertErr(self.sc("d1", [("heron", "libz", "1.0.0")]), 409, "unknown_release")
        self.assertEqual(self.sc("d1", [("wren", "libz", "1.0.0")])[0], 200)

    def test_S1_advisory_exposes_only_its_own_ecosystem(self):
        for eco in ("plain", "wren", "heron", "crane"):
            self.rel(eco, "libz", "1.0.0")
        self.adv("A1", "wren", "libz", [{"introduced": None, "fixed": "1.5.0"}])
        self.sc("d1", [("plain", "libz", "1.0.0")])
        self.sc("d2", [("wren", "libz", "1.0.0")])
        self.sc("d3", [("crane", "libz", "1.0.0")])
        self.assertEqual(self.ids(), [("d2", "A1")])
        e = self.exps()[0]
        self.assertEqual((e["ecosystem"], e["package"]), ("wren", "libz"))

    def test_S1_advisory_published_after_scans_opens_only_matching_ecosystem(self):
        self.rel("plain", "libz", "1.0.0")
        self.rel("heron", "libz", "1.0")
        self.sc("d1", [("plain", "libz", "1.0.0"), ("heron", "libz", "1.0")])
        self.adv("A1", "heron", "libz", ANY)
        self.assertEqual([(e["ecosystem"], e["advisory_id"]) for e in self.exps()], [("heron", "A1")])

    def test_S1_one_deployment_runs_both_and_both_expose(self):
        self.rel("plain", "libz", "1.0.0")
        self.rel("wren", "libz", "1.0.0")
        self.adv("A1", "plain", "libz", ANY)
        self.adv("A2", "wren", "libz", ANY)
        self.sc("d1", [("plain", "libz", "1.0.0"), ("wren", "libz", "1.0.0")])
        got = [(e["advisory_id"], e["ecosystem"]) for e in self.exps()]
        self.assertEqual(got, [("A1", "plain"), ("A2", "wren")])

    def test_S1_scan_with_same_name_twice_in_one_ecosystem_is_422_but_across_ecosystems_fine(self):
        for eco in ("plain", "wren"):
            self.rel(eco, "libz", "1.0.0")
            self.rel(eco, "libz", "1.1.0")
        self.bad(self.sc("d1", [("wren", "libz", "1.0.0"), ("wren", "libz", "1.1.0")]))
        self.bad(self.sc("d1", [(None, "libz", "1.0.0"), ("plain", "libz", "1.1.0")]))     # no ecosystem == plain
        self.assertEqual(self.sc("d1", [("wren", "libz", "1.0.0"), ("plain", "libz", "1.0.0")])[0], 200)

    def test_S1_a_failed_scan_leaves_every_ecosystem_unchanged(self):
        self.rel("wren", "libz", "1.0.0")
        self.sc("d1", [("wren", "libz", "1.0.0")], day=1)
        self.assertErr(self.sc("d1", [("wren", "libz", "1.0.0"), ("crane", "libz", "1.0.0")], day=2), 409, "unknown_release")
        self.assertEqual(self.dep()["packages"], [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}])
        self.assertEqual(self.dep()["last_scan_day"], 1)

    def test_S1_scan_replaces_across_ecosystems(self):
        self.rel("wren", "libz", "1.0.0")
        self.rel("crane", "libz", "1.0")
        self.sc("d1", [("wren", "libz", "1.0.0"), ("crane", "libz", "1.0")], day=1)
        self.sc("d1", [("crane", "libz", "1.0")], day=2)
        self.assertEqual(self.dep()["packages"], [{"ecosystem": "crane", "package": "libz", "version": "1.0"}])

    def test_S1_closing_one_ecosystem_leaves_the_other_exposure(self):
        for eco in ("plain", "wren"):
            self.rel(eco, "libz", "1.0.0")
            self.rel(eco, "libz", "2.0.0")
            self.adv("A-" + eco, eco, "libz", [{"introduced": None, "fixed": "2.0.0"}])
        self.sc("d1", [("plain", "libz", "1.0.0"), ("wren", "libz", "1.0.0")])
        self.assertEqual(self.ids(), [("d1", "A-plain"), ("d1", "A-wren")])
        self.sc("d1", [("plain", "libz", "2.0.0"), ("wren", "libz", "1.0.0")], day=1)
        self.assertEqual(self.ids(), [("d1", "A-wren")])


class Ordering(EcoCase):
    def test_S3_deployment_packages_in_ecosystem_then_package_order(self):
        names = [("wren", "a"), ("plain", "b"), ("crane", "z"), ("heron", "b"), ("plain", "a"), ("wren", "a-1"),
                 ("crane", "a"), ("heron", "a")]
        vers = {"plain": "1.0.0", "wren": "1.0.0", "heron": "1.0", "crane": "1.0"}
        for eco, name in names:
            self.rel(eco, name, vers[eco])
        self.sc("d1", [(eco, name, vers[eco]) for eco, name in names])
        got = [(p["ecosystem"], p["package"]) for p in self.dep()["packages"]]
        self.assertEqual(got, sorted(set(names)))
        self.assertEqual(got[0][0], "crane")
        self.assertEqual([e for e, _ in got], sorted(e for e, _ in got))

    def test_S3_package_names_compare_as_strings_within_an_ecosystem(self):
        for n in ("a-b", "a0", "a", "9", "aa"):
            self.rel("heron", n, "1.0")
        self.sc("d1", [("heron", n, "1.0") for n in ("a0", "a-b", "a", "9", "aa")])
        self.assertEqual([p["package"] for p in self.dep()["packages"]], sorted(["a0", "a-b", "a", "9", "aa"]))

    def test_S3_scan_response_and_get_agree_on_order(self):
        for eco in ("wren", "plain"):
            self.rel(eco, "libz", "1.0.0")
        st, body = self.sc("d1", [("wren", "libz", "1.0.0"), ("plain", "libz", "1.0.0")])
        self.assertEqual([p["ecosystem"] for p in body["deployment"]["packages"]], ["plain", "wren"])
        self.assertEqual(self.dep()["packages"], body["deployment"]["packages"])

    def test_S3_team_sees_the_same_order(self):
        self.rel("wren", "libz", "1.0.0")
        self.rel("crane", "libz", "1.0")
        self.sc("d1", [("wren", "libz", "1.0.0"), ("crane", "libz", "1.0")])
        self.assertEqual([p["ecosystem"] for p in self.dep("d1", T1)["packages"]], ["crane", "wren"])


class ExposuresFilter(EcoCase):
    def setUp(self):
        EcoCase.setUp(self)
        for eco in ECOSYSTEMS:
            v = "1.0.0" if eco in ("plain", "wren") else "1.0"
            self.rel(eco, "libz", v)
            self.adv("A-" + eco, eco, "libz", ANY)
        self.sc("d1", [("plain", "libz", "1.0.0"), ("wren", "libz", "1.0.0")])
        self.sc("d2", [("heron", "libz", "1.0"), ("crane", "libz", "1.0")])
        self.sc("d3", [("plain", "libz", "1.0.0"), ("crane", "libz", "1.0")])

    def test_S4_absent_means_every_ecosystem(self):
        self.assertEqual(len(self.exps()), 6)

    def test_S4_each_ecosystem(self):
        want = {"plain": [("d1", "A-plain"), ("d3", "A-plain")], "wren": [("d1", "A-wren")],
                "heron": [("d2", "A-heron")], "crane": [("d2", "A-crane"), ("d3", "A-crane")]}
        for eco, ids in want.items():
            with self.subTest(eco=eco):
                self.assertEqual(self.ids("?ecosystem=" + eco), ids)
                self.assertTrue(all(e["ecosystem"] == eco for e in self.exps("?ecosystem=" + eco)))

    def test_S4_invalid_values_422(self):
        for v in ("pip", "Wren", "PLAIN", "plain,wren", "wren%20", "0"):
            with self.subTest(v=v):
                self.bad(self.get("/exposures?ecosystem=" + v, OPS))

    def test_S4_combines_with_deployment_limit_and_after(self):
        self.assertEqual(self.ids("?ecosystem=crane&deployment_id=d3"), [("d3", "A-crane")])
        st, body = self.get("/exposures?ecosystem=plain&limit=1", OPS)
        self.assertEqual((st, [(e["deployment_id"], e["advisory_id"]) for e in body["exposures"]], body["has_more"]),
                         (200, [("d1", "A-plain")], True))
        st, body = self.get("/exposures?ecosystem=plain&limit=1&after=d1/A-plain", OPS)
        self.assertEqual((st, [(e["deployment_id"], e["advisory_id"]) for e in body["exposures"]], body["has_more"]),
                         (200, [("d3", "A-plain")], False))

    def test_S4_has_more_counts_only_the_filtered_ecosystem(self):
        st, body = self.get("/exposures?ecosystem=wren&limit=1", OPS)
        self.assertEqual((len(body["exposures"]), body["has_more"]), (1, False))

    def test_S4_team_filter_is_scoped_to_its_deployments(self):
        self.assertEqual(self.ids("?ecosystem=crane", T1), [("d2", "A-crane")])
        self.assertEqual(self.ids("?ecosystem=crane", T2), [("d3", "A-crane")])
        self.assertEqual(self.ids("?ecosystem=wren", T2), [])

    def test_S4_unknown_query_parameters_still_422(self):
        self.bad(self.get("/exposures?ecosystems=plain", OPS))

    def test_S4_filter_does_not_change_the_summary(self):
        self.assertEqual(self.get("/summary", OPS)[1]["open_exposures"], 6)


class SameVersion(EcoCase):
    """S6: the same version written differently is one version; S7: text is kept as written."""

    def test_S6_heron_2_0_is_2_0_0_for_releases(self):
        self.assertEqual(self.rel("heron", "heron-lib", "2.0")[0], 201)
        for v in ("2.0.0", "2.0.0.0", "0!2.0", "0!2.0.0.0.0"):
            with self.subTest(v=v):
                self.assertErr(self.rel("heron", "heron-lib", v), 409, "already_released")
        self.assertEqual(self.rel("heron", "heron-lib", "2.0.1")[0], 201)
        self.assertEqual(self.rel("heron", "heron-lib", "1!2.0")[0], 201)      # other epoch: a different version

    def test_S6_heron_suffixes_are_not_the_same_version(self):
        self.rel("heron", "libz", "2.0")
        for v in ("2.0rc1", "2.0.post1", "2.0.dev1", "2.0a1", "2.0b1"):
            with self.subTest(v=v):
                self.assertEqual(self.rel("heron", "libz", v)[0], 201)

    def test_S6_crane_revision_zero_is_no_revision(self):
        self.assertEqual(self.rel("crane", "crane-lib", "1.2")[0], 201)
        self.assertErr(self.rel("crane", "crane-lib", "1.2-0"), 409, "already_released")
        self.assertErr(self.rel("crane", "crane-lib", "0:1.2"), 409, "already_released")
        self.assertErr(self.rel("crane", "crane-lib", "1.2-000"), 409, "already_released")
        self.assertEqual(self.rel("crane", "crane-lib", "1.2-1")[0], 201)

    def test_S6_crane_leading_zeros_in_digit_runs(self):
        self.assertEqual(self.rel("crane", "libz", "1.02")[0], 201)
        self.assertErr(self.rel("crane", "libz", "1.2"), 409, "already_released")
        self.assertErr(self.rel("crane", "libz", "01.002"), 409, "already_released")

    def test_S6_wren_build_metadata_is_ignored(self):
        self.assertEqual(self.rel("wren", "wren-lib", "1.0.0+build.1")[0], 201)
        self.assertErr(self.rel("wren", "wren-lib", "1.0.0+build.2"), 409, "already_released")
        self.assertErr(self.rel("wren", "wren-lib", "1.0.0"), 409, "already_released")
        self.assertEqual(self.rel("wren", "wren-lib", "1.0.0-rc.1+build.1")[0], 201)
        self.assertErr(self.rel("wren", "wren-lib", "1.0.0-rc.1"), 409, "already_released")
        self.assertEqual(self.rel("wren", "wren-lib", "1.0.0-rc.2")[0], 201)

    def test_S6_plain_keeps_stage_1_rules(self):
        self.assertEqual(self.rel("plain", "libz", "1.0.0")[0], 201)
        self.assertErr(self.rel("plain", "libz", "1.0.0"), 409, "already_released")
        for v in ("1.0", "01.0.0", "1.0.0-rc1", "1.0.0+b", "1!1.0.0"):
            with self.subTest(v=v):
                self.bad(self.rel("plain", "libz", v))

    def test_S6_same_version_across_ecosystems_is_not_the_same_release(self):
        self.assertEqual(self.rel("heron", "libz", "1.0")[0], 201)
        self.assertEqual(self.rel("crane", "libz", "1.0")[0], 201)

    def test_S6_scan_matches_a_release_written_differently(self):
        self.rel("heron", "libz", "2.0")
        st, body = self.sc("d1", [("heron", "libz", "2.0.0")])
        self.assertEqual(st, 200, body)
        self.assertEqual(body["deployment"]["packages"], [{"ecosystem": "heron", "package": "libz", "version": "2.0.0"}])
        self.assertEqual(self.dep()["packages"][0]["version"], "2.0.0")

    def test_S6_scan_of_each_spelling_matches(self):
        self.rel("crane", "libz", "1.2")
        self.rel("wren", "libz", "1.0.0+x")
        self.assertEqual(self.sc("d1", [("crane", "libz", "1.2-0")])[0], 200)
        self.assertEqual(self.sc("d1", [("crane", "libz", "0:1.2")], day=1)[0], 200)
        self.assertEqual(self.sc("d1", [("wren", "libz", "1.0.0")], day=2)[0], 200)
        self.assertEqual(self.sc("d1", [("wren", "libz", "1.0.0+other")], day=3)[0], 200)
        self.assertEqual(self.dep()["packages"], [{"ecosystem": "wren", "package": "libz", "version": "1.0.0+other"}])

    def test_S6_scan_of_an_unreleased_version_still_409(self):
        self.rel("heron", "libz", "2.0")
        self.assertErr(self.sc("d1", [("heron", "libz", "2.0.1")]), 409, "unknown_release")
        self.assertErr(self.sc("d1", [("heron", "libz", "2.0rc1")]), 409, "unknown_release")
        self.assertErr(self.sc("d1", [("heron", "libz", "1!2.0")]), 409, "unknown_release")

    def test_S6_two_spellings_of_one_version_in_one_scan_are_a_duplicate_package(self):
        self.rel("heron", "libz", "2.0")
        self.bad(self.sc("d1", [("heron", "libz", "2.0"), ("heron", "libz", "2.0.0")]))

    def test_S7_release_keeps_its_text_even_when_a_later_spelling_is_refused(self):
        self.rel("heron", "libz", "2.0", day=3)
        self.assertErr(self.rel("heron", "libz", "2.0.0", day=4), 409, "already_released")
        self.sc("d1", [("heron", "libz", "2.0.0")], day=5)
        self.adv("A1", "heron", "libz", [{"introduced": "2.0.0.0", "fixed": None}], day=5)
        e = self.exps()[0]
        self.assertEqual(e["version"], "2.0.0")                       # as the scan wrote it

    def test_S7_ranges_are_stored_as_published(self):
        r = [{"introduced": "1.0", "fixed": "2.0.0"}, {"introduced": None, "fixed": "0.5.0.0"}]
        self.assertEqual(self.adv("A1", "heron", "libz", r)[0], 201)
        self.assertEqual(self.get("/advisories/A1", OPS)[1]["advisory"]["ranges"], r)
        r2 = [{"introduced": "1.0.0-rc.1+b5", "fixed": "1.0.0+z"}]
        self.assertEqual(self.adv("A2", "wren", "libz", r2)[0], 201)
        self.assertEqual(self.get("/advisories/A2", OPS)[1]["advisory"]["ranges"], r2)

    def test_S7_exposure_version_follows_the_latest_scan_text(self):
        self.rel("heron", "libz", "2.0")
        self.adv("A1", "heron", "libz", ANY)
        self.sc("d1", [("heron", "libz", "2.0.0")], day=1)
        opened = self.exps()[0]
        self.assertEqual((opened["version"], opened["opened_day"]), ("2.0.0", 1))
        self.sc("d1", [("heron", "libz", "2.0")], day=2)
        again = self.exps()
        self.assertEqual(len(again), 1)
        self.assertEqual((again[0]["version"], again[0]["opened_day"], again[0]["fix_by"]),
                         ("2.0", 1, opened["fix_by"]))                # same version: still the one open exposure

    def test_S7_release_response_keeps_the_text_as_given(self):
        for eco, v in (("heron", "2.0"), ("heron", "1!3.0.0.0"), ("crane", "2:0.9~rc1-1"), ("wren", "1.4.0-rc.2+exp.7"),
                       ("crane", "1.10+dfsg.1"), ("heron", "3.1.dev0"), ("heron", "2.0.post3")):
            with self.subTest(eco=eco, v=v):
                st, body = self.rel(eco, "libz", v, day=4)
                self.assertEqual((st, body), (201, {"release": {"ecosystem": eco, "package": "libz", "version": v, "day": 4, "requires": []}}))


class RangesInTheEcosystem(EcoCase):
    def test_S5_a_range_bound_must_be_a_version_of_the_advisorys_ecosystem(self):
        cases = [("plain", "1.0.0-rc1"), ("plain", "1!1.0.0"), ("plain", "1.0"), ("wren", "1.0"), ("wren", "1.0.0-"),
                 ("wren", "1.0.0-01"), ("wren", "1.0.0+"), ("heron", "1.0.0-rc1"), ("heron", "1.0rc"), ("heron", "1!"),
                 ("heron", "1.0.0.0.0.0"), ("crane", ""), ("crane", "a1.0"), ("crane", "1.0-1-1"), ("crane", "1:")]
        for i, (eco, bound) in enumerate(cases):
            with self.subTest(eco=eco, bound=bound):
                self.bad(self.adv("B%d" % i, eco, "libz", [{"introduced": bound, "fixed": None}]))
                self.bad(self.adv("C%d" % i, eco, "libz", [{"introduced": None, "fixed": bound}]))
        self.assertEqual(self.get("/summary", OPS)[1]["day"], 0)

    def test_S5_the_same_text_can_be_valid_in_one_ecosystem_and_not_another(self):
        self.assertEqual(self.adv("A1", "heron", "libz", [{"introduced": "1.0", "fixed": "2.0"}])[0], 201)
        self.bad(self.adv("A2", "plain", "libz", [{"introduced": "1.0", "fixed": "2.0"}]))
        self.assertEqual(self.adv("A3", "wren", "libz", [{"introduced": "1.0.0-rc.1", "fixed": None}])[0], 201)
        self.bad(self.adv("A4", None, "libz", [{"introduced": "1.0.0-rc.1", "fixed": None}]))

    def test_S5_introduced_must_be_older_than_fixed_in_that_ecosystem(self):
        bad = [("heron", "2.0", "2.0.0"), ("heron", "2.0", "1.9"), ("heron", "1!0.1", "9.0"),
               ("wren", "1.0.0", "1.0.0-rc.1"), ("wren", "1.0.0+a", "1.0.0+b"), ("wren", "1.0.0-rc.2", "1.0.0-rc.1"),
               ("crane", "1.2", "1.2-0"), ("crane", "1.2-2", "1.2-1"), ("crane", "1.0", "1.0~rc1"),
               ("plain", "1.10.0", "1.9.0"), ("plain", "1.0.0", "1.0.0")]
        for i, (eco, lo, hi) in enumerate(bad):
            with self.subTest(eco=eco, lo=lo, hi=hi):
                self.bad(self.adv("D%d" % i, eco, "libz", [{"introduced": lo, "fixed": hi}]))
        good = [("heron", "9.0", "1!0.1"), ("wren", "1.0.0-rc.1", "1.0.0"), ("wren", "1.0.0-alpha", "1.0.0-alpha.1"),
                ("crane", "1.0~rc1-1", "1.0-1"), ("crane", "1.2", "1.2-1"), ("heron", "2.0.dev1", "2.0a1"),
                ("heron", "2.0rc1", "2.0"), ("heron", "2.0", "2.0.post1"), ("plain", "1.9.0", "1.10.0")]
        for i, (eco, lo, hi) in enumerate(good):
            with self.subTest(good=(eco, lo, hi)):
                self.assertEqual(self.adv("E%d" % i, eco, "libz", [{"introduced": lo, "fixed": hi}])[0], 201)

    def test_S5_one_open_end_needs_no_ordering(self):
        self.assertEqual(self.adv("A1", "heron", "libz", [{"introduced": "2.0", "fixed": None}])[0], 201)
        self.assertEqual(self.adv("A2", "heron", "libz2", [{"introduced": None, "fixed": "2.0"}])[0], 201)

    def test_S5_ranges_decide_exposure_in_the_ecosystem_order(self):
        # (introduced, fixed, versions oldest first, deployments inside [introduced, fixed))
        cases = {
            "plain": ("1.9.0", "1.10.0", ["1.9.0", "1.10.0", "2.0.0"], ["d1"]),
            "wren": ("1.0.0-rc.1", "1.0.0", ["1.0.0-alpha", "1.0.0-rc.1", "1.0.0-rc.2", "1.0.0"], ["d2", "d3"]),
            "heron": ("1.0rc1", "1.0", ["1.0.dev1", "1.0rc1", "1.0", "1.0.post1"], ["d2"]),
            "crane": ("1.0~rc1-1", "1.0-1", ["1.0~rc1-1", "1.0-0", "1.0-1", "1.0+x"], ["d1", "d2"]),
        }
        for eco, (lo, hi, versions, _) in cases.items():
            for v in versions:
                self.assertEqual(self.rel(eco, "libz", v)[0], 201, (eco, v))
            self.adv("A-" + eco, eco, "libz", [{"introduced": lo, "fixed": hi}])
        for dep, idx in (("d1", 0), ("d2", 1), ("d3", 2)):
            self.sc(dep, [(eco, "libz", spec[2][idx]) for eco, spec in cases.items()])
        got = {}
        for e in self.exps():
            got.setdefault(e["advisory_id"], []).append(e["deployment_id"])
        for eco, spec in cases.items():
            with self.subTest(eco=eco):
                self.assertEqual(got.get("A-" + eco, []), spec[3])

    def test_S5_boundaries_for_wren_heron_crane(self):
        specs = [("wren", "1.0.0-rc.1", "1.0.0", "1.0.0-beta", "1.0.0-rc.1", "1.0.0-rc.9", "1.0.0"),
                 ("heron", "1.0rc1", "1.0", "1.0b2", "1.0rc1", "1.0rc2", "1.0"),
                 ("crane", "1.0-1", "1.0-3", "1.0-0", "1.0-1", "1.0-2", "1.0-3")]
        for i, (eco, lo, hi, below, at_lo, inside, at_hi) in enumerate(specs):
            with self.subTest(eco=eco):
                pkg = "p-" + eco
                day = 2 * i
                for v in (below, at_lo, inside, at_hi):
                    self.assertEqual(self.rel(eco, pkg, v, day=day)[0], 201, (eco, v))
                self.adv("A-" + eco, eco, pkg, [{"introduced": lo, "fixed": hi}], day=day)
                for dep, v in (("d1", below), ("d2", at_lo), ("d3", inside)):
                    self.assertEqual(self.sc(dep, [(eco, pkg, v)], day=day)[0], 200)
                self.assertEqual([d for d, a in self.ids() if a == "A-" + eco], ["d2", "d3"])
                self.assertEqual(self.sc("d3", [(eco, pkg, at_hi)], day=day + 1)[0], 200)
                self.assertEqual([d for d, a in self.ids() if a == "A-" + eco], ["d2"])

    def test_S6_a_range_matches_the_same_version_written_differently(self):
        self.rel("heron", "libz", "2.0")
        self.rel("crane", "libq", "1.2")
        self.adv("A1", "heron", "libz", [{"introduced": "2.0.0", "fixed": "2.1"}])
        self.adv("A2", "crane", "libq", [{"introduced": "1.2-0", "fixed": "1.3"}])
        self.sc("d1", [("heron", "libz", "2.0"), ("crane", "libq", "1.2")])
        self.assertEqual(sorted(self.ids()), [("d1", "A1"), ("d1", "A2")])

    def test_S6_fixed_bound_written_differently_excludes_the_same_version(self):
        self.rel("heron", "libz", "2.0")
        self.adv("A1", "heron", "libz", [{"introduced": "1.0", "fixed": "2.0.0"}])
        self.sc("d1", [("heron", "libz", "2.0")])
        self.assertEqual(self.ids(), [])

    def test_S6_wren_build_metadata_does_not_change_range_membership(self):
        self.rel("wren", "libz", "1.0.0+b1")
        self.adv("A1", "wren", "libz", [{"introduced": None, "fixed": "1.0.0+zzz"}])
        self.sc("d1", [("wren", "libz", "1.0.0+b1")])
        self.assertEqual(self.ids(), [])


class LengthLimit(EcoCase):
    """The 64-character limit on version text, on every surface."""

    def test_S5_wren_64_ok_65_422(self):
        ok, too_long = "1.0.0-" + "a" * 58, "1.0.0-" + "a" * 59
        self.assertEqual((len(ok), len(too_long)), (64, 65))
        self.assertEqual(self.rel("wren", "libz", ok)[0], 201)
        self.bad(self.rel("wren", "libz", too_long))

    def test_S5_crane_64_ok_65_422(self):
        ok, too_long = "1." + "a" * 62, "1." + "a" * 63
        self.assertEqual((len(ok), len(too_long)), (64, 65))
        self.assertEqual(self.rel("crane", "libz", ok)[0], 201)
        self.bad(self.rel("crane", "libz", too_long))

    def test_S5_wren_build_metadata_counts_toward_the_limit(self):
        ok, too_long = "1.0.0+" + "b" * 58, "1.0.0+" + "b" * 59
        self.assertEqual(self.rel("wren", "libz", ok)[0], 201)
        self.bad(self.rel("wren", "libz", too_long))

    def test_S5_leading_zeros_count_toward_the_limit(self):
        ok = "1:" + "0" * 5 + "1.2"
        self.assertEqual(self.rel("crane", "libz", ok)[0], 201)
        self.bad(self.rel("crane", "libz", "1.0" + "0" * 62))        # a digit run over 9 digits is invalid anyway

    def test_S5_the_limit_applies_to_ranges_and_scans(self):
        too_long = "1.0.0-" + "a" * 59
        self.bad(self.adv("A1", "wren", "libz", [{"introduced": too_long, "fixed": None}]))
        self.bad(self.adv("A2", "wren", "libz", [{"introduced": None, "fixed": too_long}]))
        self.bad(self.sc("d1", [("wren", "libz", too_long)]))
        ok = "1.0.0-" + "a" * 58
        self.assertEqual(self.adv("A3", "wren", "libz", [{"introduced": ok, "fixed": None}])[0], 201)

    def test_S5_heron_release_of_five_components_is_long_but_valid(self):
        self.assertEqual(self.rel("heron", "libz", "999999999.999999999.999999999.999999999.999999999")[0], 201)
        self.bad(self.rel("heron", "libz", "1.2.3.4.5.6"))


class PlansAndUpgrades(EcoCase):
    """S2, S7, S19 where the plan names packages: the ecosystem is in every upgrade and the version is
    the release as released. Slot sharing is item C."""

    def test_S2_plan_upgrade_carries_ecosystem_and_the_release_text(self):
        self.rel("heron", "libz", "1.0")
        self.rel("heron", "libz", "2.0")
        self.adv("A1", "heron", "libz", [{"introduced": None, "fixed": "2.0.0"}])
        self.sc("d3", [("heron", "libz", "1.0")])
        st, body = self.plan(day=0, slots=3)
        self.assertEqual(st, 201, body)
        self.assertEqual(body["plan"]["upgrades"],
                         [{"deployment_id": "d3", "ecosystem": "heron", "package": "libz", "version": "2.0"}])

    def test_S2_plain_upgrade_carries_ecosystem_plain(self):
        self.rel(None, "libz", "1.0.0")
        self.rel(None, "libz", "1.2.0")
        self.adv("A1", None, "libz", [{"introduced": None, "fixed": "1.2.0"}])
        self.sc("d3", [(None, "libz", "1.0.0")])
        up = self.plan(day=0, slots=2)[1]["plan"]["upgrades"]
        self.assertEqual(up, [{"deployment_id": "d3", "ecosystem": "plain", "package": "libz", "version": "1.2.0"}])

    def test_S1_only_releases_of_the_same_ecosystem_are_upgrade_targets(self):
        self.rel("wren", "libz", "1.0.0")
        self.rel("wren", "libz", "1.1.0")
        self.rel("plain", "libz", "5.0.0")
        self.rel("crane", "libz", "9.0")
        self.adv("A1", "wren", "libz", [{"introduced": None, "fixed": "1.1.0"}])
        self.sc("d3", [("wren", "libz", "1.0.0")])
        up = self.plan(day=0, slots=5)[1]["plan"]["upgrades"]
        self.assertEqual([(u["ecosystem"], u["package"], u["version"]) for u in up], [("wren", "libz", "1.1.0")])

    def test_S1_no_upgrade_when_only_other_ecosystems_have_newer_releases(self):
        self.rel("wren", "libz", "1.0.0")
        self.rel("plain", "libz", "2.0.0")
        self.adv("A1", "wren", "libz", ANY)
        self.sc("d3", [("wren", "libz", "1.0.0")])
        self.assertEqual(self.plan(day=0, slots=5)[1]["plan"]["upgrades"], [])

    def test_S6_a_newer_version_means_newer_in_the_ecosystem_order(self):
        # heron: 2.0rc1 < 2.0 < 2.0.post1 ; the only release newer than 2.0rc1 that closes A1 (fixed 2.0) is 2.0 itself
        for v in ("2.0rc1", "2.0", "2.0.post1", "1.9"):
            self.rel("heron", "libz", v)
        self.adv("A1", "heron", "libz", [{"introduced": None, "fixed": "2.0"}])
        self.sc("d3", [("heron", "libz", "2.0rc1")])
        up = self.plan(day=0, slots=3)[1]["plan"]["upgrades"]
        self.assertEqual(len(up), 1)
        self.assertIn(up[0]["version"], ("2.0", "2.0.post1"))       # any release that closes it, never 1.9

    def test_S6_same_version_is_not_an_upgrade(self):
        self.rel("heron", "libz", "2.0")
        self.adv("A1", "heron", "libz", ANY)
        self.sc("d3", [("heron", "libz", "2.0.0")])
        self.assertEqual(self.plan(day=0, slots=3)[1]["plan"]["upgrades"], [])

    def test_S6_plan_names_release_as_released_not_as_the_advisory_wrote_it(self):
        self.rel("crane", "libz", "1.2-1")
        self.rel("crane", "libz", "1.3")
        self.adv("A1", "crane", "libz", [{"introduced": None, "fixed": "1.3-0"}])
        self.sc("d3", [("crane", "libz", "1.2-1")])
        up = self.plan(day=0, slots=3)[1]["plan"]["upgrades"]
        self.assertEqual([u["version"] for u in up], ["1.3"])

    def test_S7_plans_do_not_change_what_runs_in_any_ecosystem(self):
        self.rel("wren", "libz", "1.0.0")
        self.rel("wren", "libz", "1.1.0")
        self.adv("A1", "wren", "libz", [{"introduced": None, "fixed": "1.1.0"}])
        self.sc("d3", [("wren", "libz", "1.0.0")])
        self.plan(day=0, slots=3)
        self.assertEqual(self.dep("d3")["packages"], [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}])
        self.assertEqual(len(self.exps()), 1)

    def test_S2_summary_and_exposure_fields_for_all_ecosystems(self):
        for eco in ("wren", "heron", "crane"):
            v = "1.0.0" if eco == "wren" else "1.0"
            self.rel(eco, "libz", v)
            self.adv("A-" + eco, eco, "libz", ANY, severity=50)
        self.sc("d1", [("wren", "libz", "1.0.0"), ("heron", "libz", "1.0"), ("crane", "libz", "1.0")], day=2)
        s = self.get("/summary", OPS)[1]
        self.assertEqual((s["open_exposures"], s["risk"]), (3, 3 * 50 * 3))
        for e in self.exps():
            self.assertEqual(set(e), {"deployment_id", "advisory_id", "ecosystem", "package", "version", "via", "opened_day",
                                      "fix_by", "exploited", "overdue", "accepted_until"})
            self.assertEqual((e["opened_day"], e["fix_by"]), (2, 92))


class Stage1ShapesStillHold(EcoCase):
    def test_S19_plain_flow_end_to_end(self):
        self.rel(None, "libz", "1.0.0")
        self.rel(None, "libz", "1.2.0")
        self.assertEqual(self.adv("A1", None, "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}])[0], 201)
        self.sc("d1", [(None, "libz", "1.0.0")])
        self.assertEqual(self.ids(), [("d1", "A1")])
        self.assertEqual(self.get("/summary", OPS)[1], {"day": 0, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 225})
        self.sc("d1", [(None, "libz", "1.2.0")], day=1)
        self.assertEqual(self.ids(), [])

    def test_S19_stage_1_error_codes_unchanged(self):
        self.rel(None, "libz", "1.0.0")
        self.assertErr(self.rel(None, "libz", "1.0.0"), 409, "already_released")
        self.assertErr(self.sc("d1", [(None, "libz", "9.9.9")]), 409, "unknown_release")
        self.bad(self.rel(None, "libz", "1.0"))
        self.assertErr(self.get("/exposures?deployment_id=nope", OPS), 404, "not_found")

    def test_S19_idempotent_replay_includes_the_ecosystem_field(self):
        first = self.rel("wren", "libz", "1.0.0", key="E1")
        self.assertEqual(first[1]["release"]["ecosystem"], "wren")
        self.assertEqual(self.rel("wren", "libz", "1.0.0", key="E1"), first)
        self.assertErr(self.rel("heron", "libz", "1.0", key="E1"), 409, "idempotency_key_reuse")

    def test_S19_refusal_replay_for_a_same_version_duplicate(self):
        self.rel("heron", "libz", "2.0")
        first = self.rel("heron", "libz", "2.0.0", key="E2")
        self.assertErr(first, 409, "already_released")
        self.assertEqual(self.rel("heron", "libz", "2.0.0", key="E2"), first)

    def test_S19_stale_time_applies_with_ecosystems(self):
        self.rel("wren", "libz", "1.0.0", day=10)
        self.assertErr(self.rel("wren", "libz", "1.1.0", day=9), 409, "stale_time")
        self.assertErr(self.sc("d1", [("wren", "libz", "1.0.0")], day=9), 409, "stale_time")

    def test_S19_teams_see_ecosystems_in_their_own_deployments(self):
        self.rel("crane", "libz", "1.0")
        self.sc("d3", [("crane", "libz", "1.0")])
        self.assertEqual(self.dep("d3", T2)["packages"], [{"ecosystem": "crane", "package": "libz", "version": "1.0"}])
        self.assertErr(self.get("/deployments/d3", T1), 404, "not_found")


class PersistenceAcrossRestart(unittest.TestCase):
    """The ecosystem, the text as written and the same-version rules survive kill -9."""

    def test_S7_restart_keeps_text_and_equivalence(self):
        import shutil
        import tempfile
        from tests.helpers import Server
        d = tempfile.mkdtemp(prefix="exposure-eco-")
        self.addCleanup(shutil.rmtree, d, True)
        srv = Server(d).start()
        self.addCleanup(srv.kill)
        srv.reset()
        srv.post("/releases", FEED, {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 1})
        srv.post("/releases", FEED, {"ecosystem": "crane", "package": "libz", "version": "1.2", "day": 1})
        srv.post("/deployments/d1/scans", SCANNER, {"day": 2, "packages": [
            {"ecosystem": "heron", "package": "libz", "version": "2.0.0"}, {"ecosystem": "crane", "package": "libz", "version": "1.2-0"}]})
        srv.post("/advisories", FEED, {"advisory_id": "A1", "ecosystem": "heron", "package": "libz", "ranges": ANY,
                                       "severity": 60, "likelihood": 1, "day": 3})
        before = (srv.get("/deployments/d1", OPS), srv.get("/exposures", OPS), srv.get("/summary", OPS))
        srv.kill()
        srv = Server(d).start()
        self.addCleanup(srv.kill)
        after = (srv.get("/deployments/d1", OPS), srv.get("/exposures", OPS), srv.get("/summary", OPS))
        self.assertEqual(before, after)
        self.assertEqual(after[0][1]["deployment"]["packages"], [
            {"ecosystem": "crane", "package": "libz", "version": "1.2-0"},
            {"ecosystem": "heron", "package": "libz", "version": "2.0.0"}])
        st, body = srv.post("/releases", FEED, {"ecosystem": "crane", "package": "libz", "version": "0:1.2", "day": 3})
        self.assertEqual((st, body["error"]["code"]), (409, "already_released"))
        self.assertEqual(srv.get("/exposures?ecosystem=heron", OPS)[1]["exposures"][0]["version"], "2.0.0")


if __name__ == "__main__":
    unittest.main()
