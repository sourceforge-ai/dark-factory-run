"""W4 black-box tests: releases, advisories, scans, changes, exposures, summary, plans (R23-R25, R31, R32)."""
import json
import unittest

from tests.helpers import FEED, OPS, SCANNER, T1, T2, ServerCase

ANY = [{"introduced": None, "fixed": None}]
R12 = [{"introduced": "1.0.0", "fixed": "1.2.0"}]


def ver(v):
    return tuple(int(x) for x in v.split("."))


def inside(v, ranges):
    return any((r["introduced"] is None or ver(v) >= ver(r["introduced"])) and
               (r["fixed"] is None or ver(v) < ver(r["fixed"])) for r in ranges)


class DomainCase(ServerCase):
    def exps(self, token=OPS, query=""):
        st, body = self.get("/exposures" + query, token)
        self.assertEqual(st, 200, body)
        return body

    def exp_list(self, token=OPS, query=""):
        return self.exps(token, query)["exposures"]

    def summary(self):
        st, body = self.get("/summary", OPS)
        self.assertEqual(st, 200, body)
        return body

    def dep(self, dep="d1", token=OPS):
        st, body = self.get("/deployments/" + dep, token)
        self.assertEqual(st, 200, body)
        return body["deployment"]

    def ok(self, resp, status=200):
        self.assertEqual(resp[0], status, resp[1])
        return resp[1]


class Releases(DomainCase):
    def test_R16_shape(self):
        self.assertEqual(self.release(version="1.2.0", day=0), (201, {"release": {"ecosystem": "plain", "package": "libz", "version": "1.2.0", "day": 0, "requires": []}}))

    def test_R16_duplicate_409_any_day_any_key(self):
        self.release()
        self.assertErr(self.release(day=5), 409, "already_released")
        self.assertErr(self.release(day=5), 409, "already_released")

    def test_R16_same_version_other_package_and_other_version_ok(self):
        self.release()
        self.assertEqual(self.release(package="libq")[0], 201)
        self.assertEqual(self.release(version="1.0.1")[0], 201)

    def test_R16_missing_fields_422(self):
        for b in ({"version": "1.0.0", "day": 0}, {"package": "libz", "day": 0}, {"package": "libz", "version": "1.0.0"}):
            self.assertErr(self.post("/releases", FEED, b), 422, "validation_failed")


class Advisories(DomainCase):
    def test_R17_shape(self):
        st, body = self.advisory(aid="A1", severity=75, likelihood=120, day=3)
        self.assertEqual(st, 201)
        self.assertEqual(body, {"advisory": {"advisory_id": "A1", "ecosystem": "plain", "package": "libz", "ranges": R12, "severity": 75,
                                             "likelihood": 120, "published_day": 3, "exploited_day": None,
                                             "amended_day": None, "withdrawn_day": None}})

    def test_R17_package_need_not_be_released(self):
        self.assertEqual(self.advisory(package="never-released")[0], 201)

    def test_R17_duplicate_id_409(self):
        self.advisory()
        self.assertErr(self.advisory(severity=1, day=4), 409, "already_exists")

    def test_R17_range_count_bounds(self):
        rng = lambda n: [{"introduced": "%d.0.0" % i, "fixed": "%d.5.0" % i} for i in range(n)]
        self.assertErr(self.advisory(ranges=[]), 422, "validation_failed")
        self.assertEqual(self.advisory(aid="A10", ranges=rng(10))[0], 201)
        self.assertErr(self.advisory(aid="A11", ranges=rng(11)), 422, "validation_failed")
        self.assertErr(self.post("/advisories", FEED, {"advisory_id": "A12", "package": "libz", "severity": 1, "likelihood": 1, "day": 0}), 422, "validation_failed")

    def test_R17_severity_likelihood_bounds(self):
        n = [0]

        def adv(**kw):
            n[0] += 1
            return self.advisory(aid="B%d" % n[0], **kw)
        for kw in (dict(severity=0), dict(severity=100), dict(likelihood=0), dict(likelihood=1000)):
            with self.subTest(ok=kw):
                self.assertEqual(adv(**kw)[0], 201)
        for kw in (dict(severity=-1), dict(severity=101), dict(likelihood=-1), dict(likelihood=1001),
                   dict(severity=True), dict(severity=50.5), dict(severity="50"), dict(likelihood=1.5), dict(likelihood=None)):
            with self.subTest(bad=kw):
                self.assertErr(adv(**kw), 422, "validation_failed")

    def test_R17_range_validation(self):
        bad = [
            [{"introduced": "1.2.0", "fixed": "1.0.0"}], [{"introduced": "1.0.0", "fixed": "1.0.0"}],
            [{"introduced": "1.0.0"}], [{"fixed": "1.0.0"}], [{"introduced": "x", "fixed": None}],
            [{"introduced": None, "fixed": "1.2"}], [{"introduced": 1, "fixed": None}], ["1.0.0"], "1.0.0",
            [{"introduced": "1.9.0", "fixed": "1.10.0", "x": 1}],
        ]
        for i, r in enumerate(bad):
            with self.subTest(i=i, r=r):
                self.assertErr(self.advisory(aid="C%d" % i, ranges=r), 422, "validation_failed")
        good = [[{"introduced": None, "fixed": None}], [{"introduced": "1.9.0", "fixed": "1.10.0"}],
                [{"introduced": None, "fixed": "0.0.1"}], [{"introduced": "0.0.0", "fixed": None}]]
        for i, r in enumerate(good):
            with self.subTest(good=i):
                self.assertEqual(self.advisory(aid="G%d" % i, ranges=r)[0], 201)

    def test_R18_exploited(self):
        self.advisory(day=3)
        st, body = self.post("/advisories/A1/exploited", FEED, {"day": 9})
        self.assertEqual(st, 200)
        self.assertEqual(body["advisory"]["exploited_day"], 9)
        self.assertEqual(set(body["advisory"]), {"advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day",
                                                "amended_day", "withdrawn_day"})
        self.assertErr(self.post("/advisories/A1/exploited", FEED, {"day": 10}), 409, "already_exploited")
        self.assertEqual(self.ok(self.get("/advisories/A1", OPS))["advisory"]["exploited_day"], 9)
        self.assertErr(self.post("/advisories/NOPE/exploited", FEED, {"day": 10}), 404, "not_found")

    def test_R18_get_advisory(self):
        self.advisory(day=3)
        st, body = self.get("/advisories/A1", OPS)
        self.assertEqual((st, body["advisory"]["published_day"], body["advisory"]["exploited_day"]), (200, 3, None))
        self.assertErr(self.get("/advisories/NOPE", OPS), 404, "not_found")

    def test_R18_exploited_day_may_precede_nothing_but_is_stored_as_given(self):
        self.advisory(day=3)
        self.assertEqual(self.ok(self.post("/advisories/A1/exploited", FEED, {"day": 3}))["advisory"]["exploited_day"], 3)

    def test_R18_exploited_extra_or_missing_day_422(self):
        self.advisory()
        self.assertErr(self.post("/advisories/A1/exploited", FEED, {}), 422, "validation_failed")
        self.assertErr(self.post("/advisories/A1/exploited", FEED, {"day": 1, "x": 1}), 422, "validation_failed")


class Scans(DomainCase):
    def test_R19_shape_and_replace(self):
        for p, v in (("libz", "1.0.0"), ("libz", "1.2.0"), ("libq", "2.0.0")):
            self.release(package=p, version=v)
        st, body = self.scan(packages=(("libz", "1.0.0"), ("libq", "2.0.0")), day=4)
        self.assertEqual(st, 200)
        self.assertEqual(body, {"deployment": {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": body["deployment"]["windows"],
                                               "packages": [{"ecosystem": "plain", "package": "libq", "version": "2.0.0"}, {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}],
                                               "last_scan_day": 4}})
        self.assertEqual(sorted(body["deployment"]["windows"]), [0, 3])
        self.scan(packages=(("libz", "1.2.0"),), day=5)
        self.assertEqual(self.dep()["packages"], [{"ecosystem": "plain", "package": "libz", "version": "1.2.0"}])
        self.assertEqual(self.dep()["last_scan_day"], 5)
        self.scan(packages=(), day=6)
        self.assertEqual(self.dep()["packages"], [])
        self.assertEqual(self.dep()["last_scan_day"], 6)

    def test_R20_get_deployment_before_first_scan(self):
        d = self.dep()
        self.assertEqual((d["packages"], d["last_scan_day"], d["criticality"], d["team_id"]), ([], None, 3, "t1"))
        self.assertEqual(set(d), {"deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day"})

    def test_R20_packages_sorted_by_package(self):
        for p in ("zeta", "alpha", "mid-1", "mid"):
            self.release(package=p)
        self.scan(packages=(("zeta", "1.0.0"), ("alpha", "1.0.0"), ("mid-1", "1.0.0"), ("mid", "1.0.0")))
        self.assertEqual([p["package"] for p in self.dep()["packages"]], ["alpha", "mid", "mid-1", "zeta"])

    def test_R19_duplicate_package_422_even_with_different_versions(self):
        self.release()
        self.release(version="1.1.0")
        self.assertErr(self.scan(packages=(("libz", "1.0.0"), ("libz", "1.1.0"))), 422, "validation_failed")
        self.assertErr(self.scan(packages=(("libz", "1.0.0"), ("libz", "1.0.0"))), 422, "validation_failed")

    def test_R19_unknown_release_409_and_nothing_changes(self):
        self.release()
        self.scan(packages=(("libz", "1.0.0"),), day=1)
        self.assertErr(self.scan(packages=(("libz", "1.0.0"), ("libz2", "1.0.0")), day=2), 409, "unknown_release")
        self.assertErr(self.scan(packages=(("libz", "9.9.9"),), day=2), 409, "unknown_release")
        d = self.dep()
        self.assertEqual((d["packages"], d["last_scan_day"]), ([{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}], 1))
        self.assertEqual(self.get("/summary", OPS)[1]["day"], 1)           # refusal did not raise the day

    def test_R19_validation_failures(self):
        self.release()
        for b in ({"day": 0}, {"packages": []}, {"day": 0, "packages": "x"}, {"day": 0, "packages": [{"package": "libz"}]},
                  {"day": 0, "packages": [{"version": "1.0.0"}]}, {"day": 0, "packages": [{"package": "libz", "version": "1.0"}]},
                  {"day": 0, "packages": [{"package": "Libz", "version": "1.0.0"}]}, {"day": 0, "packages": [None]}):
            with self.subTest(b=b):
                self.assertErr(self.post("/deployments/d1/scans", SCANNER, b), 422, "validation_failed")

    def test_R19_thirty_packages_accepted(self):
        pk = [("p%02d" % i, "1.0.0") for i in range(30)]
        for p, v in pk:
            self.release(package=p, version=v)
        self.assertEqual(self.scan(packages=pk)[0], 200)
        self.assertEqual(len(self.dep()["packages"]), 30)

    def test_R19_unknown_deployment_404_and_team_cannot_scan(self):
        self.assertErr(self.post("/deployments/nope/scans", SCANNER, {"day": 0, "packages": []}), 404, "not_found")
        self.assertErr(self.post("/deployments/d1/scans", T1, {"day": 0, "packages": []}), 403, "forbidden")

    def test_R20_team_scoping(self):
        self.assertEqual(self.get("/deployments/d1", T1)[0], 200)
        self.assertErr(self.get("/deployments/d1", T2), 404, "not_found")
        self.assertEqual(self.get("/deployments/d2", T1)[0], 200)

    def test_R1_only_scans_change_what_runs(self):
        self.seed()
        self.plan(day=0, slots=5)
        self.post("/deployments/d1/changes", OPS, {"day": 1, "criticality": 4})
        self.assertEqual(self.dep()["packages"], [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])
        self.release(version="1.3.0", day=1)
        self.assertEqual(self.dep()["packages"], [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])


class Changes(DomainCase):
    def test_R21_criticality_only_windows_only_both(self):
        d = self.ok(self.post("/deployments/d1/changes", OPS, {"day": 2, "criticality": 5}))["deployment"]
        self.assertEqual((d["criticality"], sorted(d["windows"])), (5, [0, 3]))
        d = self.ok(self.post("/deployments/d1/changes", OPS, {"day": 3, "windows": [1, 4]}))["deployment"]
        self.assertEqual((d["criticality"], sorted(d["windows"])), (5, [1, 4]))
        d = self.ok(self.post("/deployments/d1/changes", OPS, {"day": 4, "criticality": 1, "windows": [6]}))["deployment"]
        self.assertEqual((d["criticality"], d["windows"], d["deployment_id"], d["team_id"]), (1, [6], "d1", "t1"))
        self.assertEqual(self.dep()["criticality"], 1)

    def test_R21_invalid_422(self):
        bad = [{"day": 0}, {"day": 0, "criticality": 0}, {"day": 0, "criticality": 6}, {"day": 0, "criticality": "2"},
               {"day": 0, "criticality": True}, {"day": 0, "windows": []}, {"day": 0, "windows": [7]}, {"day": 0, "windows": [-1]},
               {"day": 0, "windows": [1, 1]}, {"day": 0, "windows": "1"}, {"criticality": 2}, {"day": 0, "criticality": None}]
        for b in bad:
            with self.subTest(b=b):
                self.assertErr(self.post("/deployments/d1/changes", OPS, b), 422, "validation_failed")
        self.assertEqual(self.dep()["criticality"], 3)

    def test_R21_unknown_deployment_404(self):
        self.assertErr(self.post("/deployments/nope/changes", OPS, {"day": 0, "criticality": 2}), 404, "not_found")

    def test_R21_change_keeps_packages_and_last_scan(self):
        self.seed()
        self.post("/deployments/d1/changes", OPS, {"day": 2, "criticality": 5})
        d = self.dep()
        self.assertEqual((d["packages"], d["last_scan_day"]), ([{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}], 0))

    def test_R21_change_does_not_move_fix_by_but_moves_weight(self):
        self.seed()
        before = self.exp_list()[0]
        self.assertEqual(self.summary()["risk"], 3 * 75)
        self.post("/deployments/d1/changes", OPS, {"day": 2, "criticality": 5})
        self.assertEqual(self.exp_list()[0], before)
        self.assertEqual(self.summary()["risk"], 5 * 75)

    def test_R21_change_windows_apply_to_plans_from_change_day(self):
        self.seed()
        self.post("/deployments/d1/changes", OPS, {"day": 20, "windows": [1, 4]})
        # day 21 -> 0 : not a window any more, day 22 -> 1 : window
        st, body = self.plan(day=21, slots=5)
        self.assertEqual((st, body["plan"]["upgrades"]), (201, []))
        st, body = self.plan(day=22, slots=5)
        self.assertEqual((st, [u["deployment_id"] for u in body["plan"]["upgrades"]]), (201, ["d1"]))

    def test_R21_weight_uses_criticality_as_of_day(self):
        # severity 75 -> fix_by day 30; change criticality on day 10
        self.seed()
        self.post("/deployments/d1/changes", OPS, {"day": 10, "criticality": 1})
        self.assertEqual(self.summary(), {"day": 10, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 75})


BAD_VERSIONS = ["1.2", "1", "", "1.2.3.4", "01.2.3", "1.02.3", "1.2.03", "00.0.0", "1.2.-3", "a.b.c", "1.2.3 ", " 1.2.3",
                "v1.2.3", "1.2.1000000000", "1000000000.0.0", "1.1000000000.0", "1..3", ".1.2", "1.2.", "1.2.3-rc1", "1.2.3+b",
                "+1.2.3", "1.2.3\n", "1.2.3\t", "1,2,3", "1.2.3e0", "\u0661.2.3", 123, 1.5, None, True, ["1.2.3"], {"v": 1}]
GOOD_VERSIONS = ["0.0.0", "0.0.1", "10.20.30", "999999999.999999999.999999999", "1.10.0", "123456789.0.0", "0.100.0"]
ANY_RANGE = [{"introduced": None, "fixed": None}]


class VersionGrammar(DomainCase):
    """R13: the grammar is checked on every endpoint that takes a version."""

    def test_R13_release_bad_versions_422(self):
        for v in BAD_VERSIONS:
            with self.subTest(version=v):
                self.assertErr(self.post("/releases", FEED, {"package": "libz", "version": v, "day": 0}), 422, "validation_failed")

    def test_R13_release_good_versions_201(self):
        for v in GOOD_VERSIONS:
            with self.subTest(version=v):
                self.assertEqual(self.release(version=v)[0], 201)

    def test_R13_bad_versions_in_ranges_and_scans_422(self):
        self.release()
        for v in BAD_VERSIONS[:20]:
            with self.subTest(version=v):
                self.assertErr(self.advisory(aid="V1", ranges=[{"introduced": v, "fixed": None}]), 422, "validation_failed")
                self.assertErr(self.advisory(aid="V2", ranges=[{"introduced": None, "fixed": v}]), 422, "validation_failed")
                self.assertErr(self.post("/deployments/d1/scans", SCANNER,
                                         {"day": 0, "packages": [{"package": "libz", "version": v}]}), 422, "validation_failed")
        self.assertEqual(self.get("/summary", OPS)[1]["day"], 0)

    def test_R13_versions_compare_numerically(self):
        # 1.10.0 is newer than 1.9.0 and 1.2.0 older: visible through a range
        for v in ("1.9.0", "1.10.0", "1.2.0"):
            self.release(version=v)
        self.advisory(ranges=[{"introduced": "1.9.0", "fixed": "1.10.0"}])
        self.scan(dep="d1", packages=(("libz", "1.9.0"),))
        self.scan(dep="d2", packages=(("libz", "1.10.0"),))
        self.scan(dep="d3", packages=(("libz", "1.2.0"),))
        self.assertEqual([e["deployment_id"] for e in self.exp_list()], ["d1"])

    def test_R13_zero_and_large_components_compare(self):
        for v in ("0.0.9", "0.0.10", "999999999.0.0", "100000000.0.0"):
            self.release(version=v)
        self.advisory(ranges=[{"introduced": "0.0.10", "fixed": "999999999.0.0"}])
        for dep, v in (("d1", "0.0.9"), ("d2", "0.0.10"), ("d3", "100000000.0.0")):
            self.scan(dep=dep, packages=(("libz", v),))
        self.assertEqual([e["deployment_id"] for e in self.exp_list()], ["d2", "d3"])


class RangeSemantics(DomainCase):
    """R14: both keys required, strict introduced < fixed, boundaries."""

    def test_R14_both_keys_required_and_nothing_else(self):
        for r in ([{}], [{"introduced": None}], [{"fixed": None}], [{"introduced": None, "fixed": None, "x": None}],
                  [{"introduced": "1.0.0", "fixed": "1.0.0"}], [{"introduced": "2.0.0", "fixed": "1.9.9"}],
                  [{"introduced": "1.0.0", "fixed": "1.2.0"}, {"introduced": "3.0.0", "fixed": "2.0.0"}], [[]], [None], {}):
            with self.subTest(r=r):
                self.assertErr(self.advisory(aid="R1", ranges=r), 422, "validation_failed")
        self.assertEqual(self.get("/advisories/R1", OPS)[0], 404)

    def test_R14_open_ends_and_overlapping_ranges_stored_as_given(self):
        r = [{"introduced": "1.0.0", "fixed": None}, {"introduced": None, "fixed": "1.0.0"}, {"introduced": "1.5.0", "fixed": "1.6.0"}]
        self.assertEqual(self.advisory(ranges=r)[0], 201)
        self.assertEqual(self.get("/advisories/A1", OPS)[1]["advisory"]["ranges"], r)

    def test_R14_boundaries_introduced_inclusive_fixed_exclusive(self):
        for v in ("0.9.9", "1.0.0", "1.1.9", "1.2.0"):
            self.release(version=v)
        self.advisory()
        for dep, v in (("d1", "0.9.9"), ("d2", "1.0.0"), ("d3", "1.1.9")):
            self.scan(dep=dep, packages=(("libz", v),))
        self.assertEqual([e["deployment_id"] for e in self.exp_list()], ["d2", "d3"])
        self.scan(dep="d3", packages=(("libz", "1.2.0"),), day=1)
        self.assertEqual([e["deployment_id"] for e in self.exp_list()], ["d2"])

    def test_R14_open_ended_ranges(self):
        for v in ("0.0.0", "5.0.0", "9.9.9"):
            self.release(version=v)
        self.advisory(aid="LOW", ranges=[{"introduced": None, "fixed": "5.0.0"}])
        self.advisory(aid="HIGH", ranges=[{"introduced": "5.0.0", "fixed": None}])
        self.advisory(aid="ALL", ranges=ANY_RANGE)
        for dep, v in (("d1", "0.0.0"), ("d2", "5.0.0"), ("d3", "9.9.9")):
            self.scan(dep=dep, packages=(("libz", v),))
        got = sorted((e["deployment_id"], e["advisory_id"]) for e in self.exp_list())
        self.assertEqual(got, [("d1", "ALL"), ("d1", "LOW"), ("d2", "ALL"), ("d2", "HIGH"), ("d3", "ALL"), ("d3", "HIGH")])


class Validation(DomainCase):
    """R10, R15, R17: strict bodies on the W2 endpoints."""

    def test_R10_day_must_be_integer_at_least_zero(self):
        self.release()
        self.advisory(aid="A9")
        reqs = [("/releases", FEED, {"package": "libq", "version": "1.0.0"}),
                ("/advisories", FEED, {"advisory_id": "A8", "package": "libz", "ranges": ANY_RANGE, "severity": 1, "likelihood": 1}),
                ("/advisories/A9/exploited", FEED, {}),
                ("/deployments/d1/scans", SCANNER, {"packages": []}),
                ("/deployments/d1/changes", OPS, {"criticality": 2})]
        for path, tok, base in reqs:
            for day in (-1, 1.0, 1.5, "1", None, True, False, [0], {}):
                with self.subTest(path=path, day=day):
                    self.assertErr(self.post(path, tok, dict(base, day=day)), 422, "validation_failed")
            with self.subTest(path=path, day="missing"):
                self.assertErr(self.post(path, tok, base), 422, "validation_failed")
        self.assertEqual(self.get("/summary", OPS)[1]["day"], 0)

    def test_R15_package_names(self):
        for n in ("a", "0", "a-b", "0abc", "a" * 64, "9-9"):
            with self.subTest(good=n):
                self.assertEqual(self.release(package=n)[0], 201)
        for n in ("", "-a", "A", "Libz", "a_b", "a.b", "a" * 65, "a b", "\u00e9", "a/b", "a\n", "a-b\n", 5, None, ["a"]):
            with self.subTest(bad=n):
                self.assertErr(self.release(package=n), 422, "validation_failed")

    def test_R15_advisory_ids(self):
        for i in ("A", "a", "1", "A_b.c:d-e", "a" * 64, "-", "_", ".", ":"):
            with self.subTest(good=i):
                self.assertEqual(self.advisory(aid=i)[0], 201)
        for i in ("", "a" * 65, "a b", "a/b", "\u00e9", "a@b", "a\n", "A1\n", 7, None):
            with self.subTest(bad=i):
                self.assertErr(self.advisory(aid=i), 422, "validation_failed")

    def test_R15_advisory_package_name_validated(self):
        self.assertErr(self.advisory(package="Bad_Name"), 422, "validation_failed")

    def test_R17_unknown_fields_everywhere(self):
        self.release()
        self.advisory()
        bodies = [("/releases", FEED, {"package": "libq", "version": "1.0.0", "day": 0, "x": 1}),
                  ("/advisories", FEED, {"advisory_id": "A9", "package": "libz", "ranges": ANY_RANGE, "severity": 1, "likelihood": 1, "day": 0, "x": 1}),
                  ("/advisories/A1/exploited", FEED, {"day": 0, "x": 1}),
                  ("/deployments/d1/scans", SCANNER, {"day": 0, "packages": [], "x": 1}),
                  ("/deployments/d1/scans", SCANNER, {"day": 0, "packages": [{"package": "libz", "version": "1.0.0", "x": 1}]}),
                  ("/deployments/d1/changes", OPS, {"day": 0, "criticality": 2, "x": 1})]
        for path, tok, body in bodies:
            with self.subTest(path=path, body=body):
                self.assertErr(self.post(path, tok, body), 422, "validation_failed")

    def test_R17_non_object_bodies_422(self):
        self.advisory()
        for path, tok in (("/releases", FEED), ("/advisories", FEED), ("/advisories/A1/exploited", FEED),
                          ("/deployments/d1/scans", SCANNER), ("/deployments/d1/changes", OPS)):
            for raw in (b"", b"[]", b"null", b"1", b"\"x\"", b"{", b"true"):
                with self.subTest(path=path, raw=raw):
                    self.assertErr(self.srv.request("POST", path, tok, raw=raw, key="kraw"), 422, "validation_failed")

    def test_R18_path_404_before_body_422_and_403_before_404(self):
        self.assertErr(self.post("/deployments/nope/scans", SCANNER, {"junk": 1}), 404, "not_found")
        self.assertErr(self.post("/deployments/nope/changes", OPS, {"junk": 1}), 404, "not_found")
        self.assertErr(self.post("/advisories/nope/exploited", FEED, {"junk": 1}), 404, "not_found")
        self.assertErr(self.post("/deployments/nope/scans", OPS, {"junk": 1}), 403, "forbidden")
        self.assertErr(self.post("/advisories/nope/exploited", SCANNER, {"junk": 1}), 403, "forbidden")

    def test_R24_every_advisory_field_is_required(self):
        base = {"advisory_id": "A9", "package": "libz", "ranges": ANY_RANGE, "severity": 1, "likelihood": 1, "day": 0}
        for k in base:
            with self.subTest(missing=k):
                b = dict(base)
                del b[k]
                self.assertErr(self.post("/advisories", FEED, b), 422, "validation_failed")


class StaleTime(DomainCase):
    """R11: a day lower than the highest accepted day is 409 stale_time on every W2 endpoint; nothing changes."""

    def setUp(self):
        DomainCase.setUp(self)
        self.assertEqual(self.release(version="1.0.0", day=10)[0], 201)
        self.advisory(aid="A1", day=10)

    def test_R11_each_endpoint(self):
        self.assertErr(self.release(version="2.0.0", day=9), 409, "stale_time")
        self.assertErr(self.advisory(aid="A2", day=9), 409, "stale_time")
        self.assertErr(self.post("/advisories/A1/exploited", FEED, {"day": 9}), 409, "stale_time")
        # stage 4: a scan may be up to 14 days late, so a scan of day 9 (highest 10) is accepted
        self.assertErr(self.post("/deployments/d1/changes", OPS, {"day": 9, "criticality": 5}), 409, "stale_time")
        self.assertEqual(self.get("/advisories/A2", OPS)[0], 404)
        self.assertIsNone(self.get("/advisories/A1", OPS)[1]["advisory"]["exploited_day"])
        d = self.dep()
        self.assertEqual((d["packages"], d["last_scan_day"], d["criticality"]), ([], None, 3))
        self.assertEqual(self.release(version="2.0.0", day=10)[0], 201)       # not stored by the refusal above

    def test_R11_equal_day_is_fine(self):
        self.assertEqual(self.scan(day=10)[0], 200)
        self.assertEqual(self.post("/advisories/A1/exploited", FEED, {"day": 10})[0], 200)

    def test_R11_stale_beats_state_errors(self):
        self.assertErr(self.release(version="1.0.0", day=5), 409, "stale_time")          # duplicate would be already_released
        self.assertErr(self.advisory(aid="A1", day=5), 409, "stale_time")                # duplicate would be already_exists
        self.assertErr(self.scan(packages=(("libz", "9.9.9"),), day=5), 409, "unknown_release")   # stage 4: 5 days late is accepted as to time
        self.post("/advisories/A1/exploited", FEED, {"day": 10})
        self.assertErr(self.post("/advisories/A1/exploited", FEED, {"day": 5}), 409, "stale_time")   # would be already_exploited

    def test_R11_validation_beats_stale(self):
        self.assertErr(self.post("/releases", FEED, {"package": "libz", "version": "bad", "day": 5}), 422, "validation_failed")
        self.assertErr(self.post("/deployments/d1/changes", OPS, {"day": 5}), 422, "validation_failed")

    def test_R11_state_errors_do_not_raise_the_day(self):
        self.assertErr(self.release(version="1.0.0", day=50), 409, "already_released")
        self.assertErr(self.advisory(aid="A1", day=50), 409, "already_exists")
        self.assertErr(self.scan(packages=(("libz", "9.9.9"),), day=50), 409, "unknown_release")
        self.assertErr(self.post("/deployments/nope/scans", SCANNER, {"day": 50, "packages": []}), 404, "not_found")
        self.assertErr(self.post("/advisories/NOPE/exploited", FEED, {"day": 50}), 404, "not_found")
        self.assertEqual(self.summary()["day"], 10)
        self.assertEqual(self.release(version="1.1.0", day=11)[0], 201)

    def test_R11_successes_raise_the_day_on_each_endpoint(self):
        steps = (
            (lambda d: self.release(version="3.0.0", day=d), 11),
            (lambda d: self.advisory(aid="A5", day=d), 12),
            (lambda d: self.post("/advisories/A5/exploited", FEED, {"day": d}), 13),
            (lambda d: self.scan(day=d), 14),
            (lambda d: self.post("/deployments/d1/changes", OPS, {"day": d, "criticality": 2}), 15))
        for n, (fn, day) in enumerate(steps):
            with self.subTest(step=n):
                self.assertIn(fn(day)[0], (200, 201))
                self.assertEqual(self.summary()["day"], day)


class MoreReleasesAdvisories(DomainCase):
    def test_R23_release_day_is_the_request_day_and_response_has_exact_keys(self):
        st, body = self.release(package="a-b", version="12.0.3", day=77)
        self.assertEqual((st, body), (201, {"release": {"ecosystem": "plain", "package": "a-b", "version": "12.0.3", "day": 77, "requires": []}}))

    def test_R23_duplicate_is_per_package_and_exact_version(self):
        self.release(version="1.0.0")
        self.assertEqual(self.release(version="1.0.1")[0], 201)
        self.assertEqual(self.release(package="other", version="1.0.0")[0], 201)
        self.assertErr(self.release(version="1.0.0"), 409, "already_released")

    def test_R24_get_returns_what_was_posted(self):
        r = [{"introduced": None, "fixed": "2.0.0"}, {"introduced": "3.0.0", "fixed": None}]
        self.advisory(aid="X:1", package="pkg-1", ranges=r, severity=100, likelihood=0, day=4)
        self.assertEqual(self.get("/advisories/X:1", OPS)[1], {"advisory": {
            "advisory_id": "X:1", "ecosystem": "plain", "package": "pkg-1", "ranges": r, "severity": 100, "likelihood": 0,
            "published_day": 4, "exploited_day": None,
            "amended_day": None, "withdrawn_day": None}})

    def test_R24_get_advisory_roles(self):
        self.advisory()
        for tok in (FEED, SCANNER, T1):
            self.assertErr(self.get("/advisories/A1", tok), 403, "forbidden")

    def test_R24_advisory_id_is_case_sensitive(self):
        self.assertEqual(self.advisory(aid="a1")[0], 201)
        self.assertEqual(self.advisory(aid="A1")[0], 201)
        self.assertErr(self.advisory(aid="a1"), 409, "already_exists")

    def test_R25_exploited_response_is_the_full_advisory(self):
        r = [{"introduced": "1.0.0", "fixed": "1.2.0"}]
        self.advisory(ranges=r, severity=60, likelihood=7, day=2)
        self.assertEqual(self.post("/advisories/A1/exploited", FEED, {"day": 5}),
                         (200, {"advisory": {"advisory_id": "A1", "ecosystem": "plain", "package": "libz", "ranges": r, "severity": 60,
                                             "likelihood": 7, "published_day": 2, "exploited_day": 5,
                                             "amended_day": None, "withdrawn_day": None}}))

    def test_R25_second_flag_leaves_first_day(self):
        self.advisory()
        self.post("/advisories/A1/exploited", FEED, {"day": 5})
        self.assertErr(self.post("/advisories/A1/exploited", FEED, {"day": 6}), 409, "already_exploited")
        self.assertEqual(self.get("/advisories/A1", OPS)[1]["advisory"]["exploited_day"], 5)

    def test_R25_only_feed_may_flag(self):
        self.advisory()
        for tok in (SCANNER, OPS, T1):
            self.assertErr(self.post("/advisories/A1/exploited", tok, {"day": 1}), 403, "forbidden")


class MoreScansChanges(DomainCase):
    def test_R26_scan_atomic_on_every_refusal(self):
        self.release()
        self.scan(day=1)
        before = self.dep()
        self.assertErr(self.scan(packages=(("libz", "1.0.0"), ("libz", "1.0.0")), day=2), 422, "validation_failed")
        self.assertErr(self.scan(packages=(("libz", "1.0.0"), ("nope", "1.0.0")), day=2), 409, "unknown_release")
        self.assertErr(self.scan(packages=(("libz", "1.0.1"),), day=2), 409, "unknown_release")
        self.assertEqual(self.dep(), before)

    def test_R26_a_version_released_for_another_package_is_unknown(self):
        self.release(package="libq", version="1.0.0")
        self.assertErr(self.scan(packages=(("libz", "1.0.0"),)), 409, "unknown_release")

    def test_R26_scan_replaces_not_merges(self):
        for p in ("a", "b", "c"):
            self.release(package=p)
        self.scan(packages=(("a", "1.0.0"), ("b", "1.0.0")), day=1)
        self.scan(packages=(("c", "1.0.0"),), day=2)
        self.assertEqual(self.dep()["packages"], [{"ecosystem": "plain", "package": "c", "version": "1.0.0"}])

    def test_R26_scans_are_per_deployment(self):
        self.release()
        self.scan(dep="d1", day=1)
        self.assertEqual(self.dep("d2")["packages"], [])
        self.assertIsNone(self.dep("d2")["last_scan_day"])

    def test_R26_last_scan_day_is_the_scan_request_day(self):
        self.release()
        self.scan(day=7)
        self.assertEqual(self.dep()["last_scan_day"], 7)
        self.scan(day=7)
        self.scan(day=9)
        self.assertEqual(self.dep()["last_scan_day"], 9)

    def test_R26_empty_scan_of_an_empty_deployment_sets_last_scan_day(self):
        self.assertEqual(self.scan(packages=(), day=3)[0], 200)
        self.assertEqual(self.dep()["last_scan_day"], 3)

    def test_R26_only_the_scanner_may_scan(self):
        for tok in (FEED, OPS, T1, T2):
            self.assertErr(self.post("/deployments/d1/scans", tok, {"day": 0, "packages": []}), 403, "forbidden")

    def test_R27_get_deployment_roles(self):
        for tok in (FEED, SCANNER):
            self.assertErr(self.get("/deployments/d1", tok), 403, "forbidden")
        self.assertEqual(self.get("/deployments/d3", T2)[0], 200)
        self.assertErr(self.get("/deployments/d3", T1), 404, "not_found")
        self.assertErr(self.get("/deployments/nope", OPS), 404, "not_found")

    def test_R27_windows_as_reset(self):
        self.assertEqual(self.dep("d1")["windows"], [0, 3])
        self.assertEqual(self.dep("d3")["windows"], [0, 1, 2, 3, 4, 5, 6])

    def test_R28_windows_are_returned_as_given(self):
        d = self.ok(self.post("/deployments/d1/changes", OPS, {"day": 1, "windows": [5, 2, 4]}))["deployment"]
        self.assertEqual(sorted(d["windows"]), [2, 4, 5])

    def test_R28_response_is_the_whole_deployment(self):
        self.release()
        self.scan(day=1)
        d = self.ok(self.post("/deployments/d1/changes", OPS, {"day": 2, "criticality": 4}))["deployment"]
        self.assertEqual(d, {"deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": [0, 3],
                             "packages": [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}], "last_scan_day": 1})

    def test_R28_nulls_and_foreign_fields_are_422(self):
        for b in ({"day": 0, "criticality": None, "windows": None}, {"day": 0, "windows": None}, {"day": 0, "team_id": "t2"},
                  {"day": 0, "criticality": 2, "extra": 1}):
            with self.subTest(b=b):
                self.assertErr(self.post("/deployments/d1/changes", OPS, b), 422, "validation_failed")

    def test_R28_only_ops_may_change(self):
        for tok in (FEED, SCANNER, T1):
            self.assertErr(self.post("/deployments/d1/changes", tok, {"day": 0, "criticality": 2}), 403, "forbidden")

    def test_R28_change_touches_one_deployment_only(self):
        self.post("/deployments/d1/changes", OPS, {"day": 1, "criticality": 5, "windows": [6]})
        self.assertEqual((self.dep("d2")["criticality"], self.dep("d2")["windows"]), (2, [1]))
        self.assertEqual((self.dep("d3")["criticality"], self.dep("d3")["windows"]), (4, [0, 1, 2, 3, 4, 5, 6]))

    def test_R28_repeated_changes_last_one_wins(self):
        self.post("/deployments/d1/changes", OPS, {"day": 1, "criticality": 5})
        self.post("/deployments/d1/changes", OPS, {"day": 2, "criticality": 2})
        self.assertEqual(self.dep()["criticality"], 2)


if __name__ == "__main__":
    unittest.main()
