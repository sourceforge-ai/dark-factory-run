"""W4 black-box tests: releases, advisories, scans, changes, exposures, summary, plans (R16-R25, R31, R32)."""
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


def exposure(dep, adv, pkg, version, opened, fix_by, exploited=False, overdue=False):
    return {"deployment_id": dep, "advisory_id": adv, "package": pkg, "version": version,
            "opened_day": opened, "fix_by": fix_by, "exploited": exploited, "overdue": overdue}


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
        self.assertEqual(self.release(version="1.2.0", day=0), (201, {"release": {"package": "libz", "version": "1.2.0", "day": 0}}))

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
        self.assertEqual(body, {"advisory": {"advisory_id": "A1", "package": "libz", "ranges": R12, "severity": 75,
                                             "likelihood": 120, "published_day": 3, "exploited_day": None}})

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
        self.assertEqual(set(body["advisory"]), {"advisory_id", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day"})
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
                                               "packages": [{"package": "libq", "version": "2.0.0"}, {"package": "libz", "version": "1.0.0"}],
                                               "last_scan_day": 4}})
        self.assertEqual(sorted(body["deployment"]["windows"]), [0, 3])
        self.scan(packages=(("libz", "1.2.0"),), day=5)
        self.assertEqual(self.dep()["packages"], [{"package": "libz", "version": "1.2.0"}])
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
        self.assertEqual((d["packages"], d["last_scan_day"]), ([{"package": "libz", "version": "1.0.0"}], 1))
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
        self.assertEqual(self.dep()["packages"], [{"package": "libz", "version": "1.0.0"}])
        self.release(version="1.3.0", day=1)
        self.assertEqual(self.dep()["packages"], [{"package": "libz", "version": "1.0.0"}])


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
        self.assertEqual((d["packages"], d["last_scan_day"]), ([{"package": "libz", "version": "1.0.0"}], 0))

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


class Exposures(DomainCase):
    def test_R22_shape_and_scan_opens(self):
        self.seed()
        self.assertEqual(self.exps(), {"exposures": [exposure("d1", "A1", "libz", "1.0.0", 0, 30)], "has_more": False})

    def test_R17_publication_opens_for_deployments_already_running(self):
        self.release()
        self.scan(day=2)
        self.assertEqual(self.exp_list(), [])
        self.advisory(day=5)
        self.assertEqual(self.exp_list(), [exposure("d1", "A1", "libz", "1.0.0", 5, 35)])

    def test_R22_advisory_before_release_and_scan(self):
        self.advisory(package="libz")
        self.release()
        self.assertEqual(self.exp_list(), [])        # release alone opens nothing (R32)
        self.scan(day=0)
        self.assertEqual(len(self.exp_list()), 1)

    def test_R32_new_release_opens_nothing(self):
        self.seed()
        self.release(version="1.1.0", day=1)
        self.assertEqual(len(self.exp_list()), 1)

    def test_R2_range_boundaries(self):
        for v in ("0.9.9", "1.0.0", "1.1.9", "1.2.0", "1.10.0"):
            self.release(version=v)
        self.advisory()          # [1.0.0, 1.2.0)
        expect = {"0.9.9": False, "1.0.0": True, "1.1.9": True, "1.2.0": False, "1.10.0": False}
        for v, hit in expect.items():
            with self.subTest(v=v):
                self.scan(packages=(("libz", v),))
                self.assertEqual(len(self.exp_list()), 1 if hit else 0)

    def test_R2_numeric_compare_and_null_ends_and_multiple_ranges(self):
        for v in ("1.9.0", "1.10.0", "2.0.0", "3.0.0", "0.1.0"):
            self.release(version=v)
        self.advisory(aid="N1", ranges=[{"introduced": None, "fixed": "1.9.0"}])
        self.advisory(aid="N2", ranges=[{"introduced": "1.10.0", "fixed": None}])
        self.advisory(aid="N3", ranges=[{"introduced": "0.1.0", "fixed": "0.2.0"}, {"introduced": "2.0.0", "fixed": "2.5.0"}])
        want = {"0.1.0": ["N1", "N3"], "1.9.0": [], "1.10.0": ["N2"], "2.0.0": ["N2", "N3"], "3.0.0": ["N2"]}
        for v, ids in want.items():
            with self.subTest(v=v):
                self.scan(packages=(("libz", v),))
                self.assertEqual([e["advisory_id"] for e in self.exp_list()], ids)

    def test_R2_other_package_not_exposed(self):
        self.release(package="libq", version="1.0.0")
        self.release()
        self.advisory(package="libz")
        self.scan(packages=(("libq", "1.0.0"),))
        self.assertEqual(self.exp_list(), [])

    def test_R19_closes_when_scan_stops_it_and_reopens_as_new(self):
        self.seed()                                  # opened day 0
        self.scan(packages=(("libz", "1.2.0"),), day=3)
        self.assertEqual(self.exp_list(), [])
        self.scan(packages=(("libz", "1.0.0"),), day=10)
        self.assertEqual(self.exp_list(), [exposure("d1", "A1", "libz", "1.0.0", 10, 40)])
        self.scan(packages=(), day=11)
        self.assertEqual(self.exp_list(), [])

    def test_R19_version_change_still_matching_is_same_exposure(self):
        self.release(version="1.0.0")
        self.release(version="1.1.0")
        self.advisory()
        self.scan(packages=(("libz", "1.0.0"),), day=1)
        self.scan(packages=(("libz", "1.1.0"),), day=5)
        self.assertEqual(self.exp_list(), [exposure("d1", "A1", "libz", "1.1.0", 1, 31)])

    def test_R19_rescan_same_state_keeps_exposure(self):
        self.seed()
        self.scan(day=9)
        self.assertEqual(self.exp_list(), [exposure("d1", "A1", "libz", "1.0.0", 0, 30)])

    def test_R5_fix_by_by_severity(self):
        table = [(100, 7), (90, 7), (89, 30), (70, 30), (69, 90), (40, 90), (39, 180), (0, 180)]
        for sev, add in table:
            with self.subTest(sev=sev):
                self.srv.reset()
                self.release()
                self.assertEqual(self.advisory(severity=sev, day=2)[0], 201)
                self.scan(day=2)
                self.assertEqual(self.exp_list()[0]["fix_by"], 2 + add)
                self.assertEqual(self.exp_list()[0]["opened_day"], 2)

    def test_R5_fix_by_never_changes(self):
        self.seed()
        self.post("/deployments/d1/changes", OPS, {"day": 2, "criticality": 5, "windows": [1]})
        self.post("/advisories/A1/exploited", FEED, {"day": 3})
        self.scan(packages=(("libz", "1.0.0"),), day=4)
        self.assertEqual(self.exp_list()[0]["fix_by"], 30)
        self.assertEqual(self.exp_list()[0]["opened_day"], 0)

    def test_R31_exploited_flag_on_open_and_later_exposures(self):
        self.seed()
        self.assertFalse(self.exp_list()[0]["exploited"])
        self.post("/advisories/A1/exploited", FEED, {"day": 2})
        self.assertTrue(self.exp_list()[0]["exploited"])
        self.scan(packages=(("libz", "1.2.0"),), day=3)
        self.scan(packages=(("libz", "1.0.0"),), day=4)
        self.assertTrue(self.exp_list()[0]["exploited"])

    def test_R22_overdue_is_strictly_after_fix_by(self):
        self.seed()                                   # fix_by 30
        self.release(version="5.0.0", package="libq", day=30)
        self.assertFalse(self.exp_list()[0]["overdue"])
        self.release(version="5.0.0", package="libr", day=31)
        self.assertTrue(self.exp_list()[0]["overdue"])
        self.assertEqual(self.exp_list()[0]["fix_by"], 30)

    def test_R23_ordering_and_team_scoping(self):
        self.release()
        for aid in ("A2", "A10", "A1", "B1", "a0"):
            self.advisory(aid=aid)
        for d in ("d3", "d2", "d1"):
            self.scan(dep=d)
        ops = [(e["deployment_id"], e["advisory_id"]) for e in self.exp_list()]
        want = [(d, a) for d in ("d1", "d2", "d3") for a in ("A1", "A10", "A2", "B1", "a0")]
        self.assertEqual(ops, want)
        self.assertEqual({e["deployment_id"] for e in self.exp_list(T1)}, {"d1", "d2"})
        self.assertEqual({e["deployment_id"] for e in self.exp_list(T2)}, {"d3"})
        self.assertEqual(len(self.exp_list(T1)), 10)

    def test_R23_deployment_filter(self):
        self.seed()
        self.scan(dep="d3", day=0)
        self.assertEqual([e["deployment_id"] for e in self.exp_list(OPS, "?deployment_id=d3")], ["d3"])
        self.assertEqual(self.exp_list(OPS, "?deployment_id=d2"), [])
        self.assertEqual(self.exp_list(T1, "?deployment_id=d1")[0]["deployment_id"], "d1")
        self.assertErr(self.get("/exposures?deployment_id=nope", OPS), 404, "not_found")
        self.assertErr(self.get("/exposures?deployment_id=nope", T1), 404, "not_found")
        self.assertErr(self.get("/exposures?deployment_id=d3", T1), 404, "not_found")

    def make_many(self, n_adv=7):
        self.release()
        for i in range(n_adv):
            self.advisory(aid="A%02d" % i)
        for d in ("d1", "d2"):
            self.scan(dep=d)

    def test_R23_pagination_limit_after_has_more(self):
        self.make_many()                                  # 14 exposures
        got, after, pages = [], None, 0
        while True:
            q = "?limit=4" + ("&after=" + after if after else "")
            body = self.exps(OPS, q)
            pages += 1
            self.assertLessEqual(len(body["exposures"]), 4)
            got += [(e["deployment_id"], e["advisory_id"]) for e in body["exposures"]]
            if not body["has_more"]:
                break
            self.assertEqual(len(body["exposures"]), 4)
            last = body["exposures"][-1]
            after = "%s/%s" % (last["deployment_id"], last["advisory_id"])
            self.assertLess(pages, 10)
        self.assertEqual(pages, 4)
        self.assertEqual(got, sorted(got))
        self.assertEqual(len(got), 14)
        self.assertEqual(len(set(got)), 14)

    def test_R23_exact_page_has_more_false_and_limit_bounds(self):
        self.make_many()
        body = self.exps(OPS, "?limit=14")
        self.assertEqual((len(body["exposures"]), body["has_more"]), (14, False))
        body = self.exps(OPS, "?limit=13")
        self.assertEqual((len(body["exposures"]), body["has_more"]), (13, True))
        self.assertEqual(len(self.exps(OPS, "?limit=1")["exposures"]), 1)
        self.assertEqual(len(self.exps(OPS, "?limit=500")["exposures"]), 14)
        for q in ("?limit=0", "?limit=501", "?limit=-1", "?limit=abc", "?limit=", "?limit=1.5"):
            with self.subTest(q=q):
                self.assertErr(self.get("/exposures" + q, OPS), 422, "validation_failed")

    def test_R23_default_limit_100(self):
        self.release()
        for i in range(101):
            self.advisory(aid="X%03d" % i)
        self.scan()
        body = self.exps()
        self.assertEqual((len(body["exposures"]), body["has_more"]), (100, True))
        self.assertEqual(body["exposures"][-1]["advisory_id"], "X099")
        rest = self.exps(OPS, "?after=d1/X099")
        self.assertEqual(([e["advisory_id"] for e in rest["exposures"]], rest["has_more"]), (["X100"], False))

    def test_R23_after_semantics_and_validation(self):
        self.make_many()
        body = self.exps(OPS, "?after=d1/A03")
        self.assertEqual(body["exposures"][0]["advisory_id"], "A04")
        self.assertEqual(self.exps(OPS, "?after=d1/A03x")["exposures"][0]["advisory_id"], "A04")   # need not exist
        self.assertEqual(self.exps(OPS, "?after=d1/A06")["exposures"][0]["deployment_id"], "d2")
        self.assertEqual(self.exps(OPS, "?after=d2/A06"), {"exposures": [], "has_more": False})
        self.assertEqual(self.exps(OPS, "?after=d0/zzz")["exposures"][0], exposure("d1", "A00", "libz", "1.0.0", 0, 30))
        for q in ("?after=d1", "?after=", "?after=d1/", "?after=/A1", "?after=d1/A1/x", "?after=a%20b/A1", "?after=d1:A1"):
            with self.subTest(q=q):
                self.assertErr(self.get("/exposures" + q, OPS), 422, "validation_failed")

    def test_R23_unknown_query_param_422(self):
        self.assertErr(self.get("/exposures?foo=1", OPS), 422, "validation_failed")
        self.assertErr(self.get("/exposures?limit=5&foo=1", T1), 422, "validation_failed")

    def test_R23_team_pagination_scoped(self):
        self.make_many()
        self.scan(dep="d3")
        body = self.exps(T1, "?limit=5")
        self.assertEqual(len(body["exposures"]), 5)
        self.assertTrue(body["has_more"])
        body = self.exps(T2)
        self.assertEqual({e["deployment_id"] for e in body["exposures"]}, {"d3"})


class Summary(DomainCase):
    def test_R25_empty(self):
        self.assertEqual(self.summary(), {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})

    def test_R25_weights(self):
        self.seed()                                    # crit 3, sev 75
        self.assertEqual(self.summary(), {"day": 0, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 225})
        self.post("/advisories/A1/exploited", FEED, {"day": 1})
        self.assertEqual(self.summary(), {"day": 1, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 2250})
        self.release(package="libq", day=30)
        self.assertEqual(self.summary()["risk"], 2250)                     # day 30 == fix_by: not overdue
        self.release(package="libq", version="1.0.1", day=31)
        self.assertEqual(self.summary(), {"day": 31, "open_exposures": 1, "overdue": 1, "exploited_open": 1, "risk": 3 * 75 * 10 * 5})

    def test_R25_overdue_only_multiplier(self):
        self.seed()
        self.release(package="libq", day=31)
        self.assertEqual(self.summary()["risk"], 3 * 75 * 5)

    def test_R25_exploited_day_in_future_of_summary_is_not_possible_but_flag_day_is_highest(self):
        self.seed()
        self.post("/advisories/A1/exploited", FEED, {"day": 5})
        self.assertEqual(self.summary()["risk"], 3 * 75 * 10)

    def test_R25_closing_removes_risk_and_sums_several(self):
        self.seed()
        self.scan(dep="d3", day=0)
        self.assertEqual(self.summary()["risk"], 75 * (3 + 4))
        self.assertEqual(self.summary()["open_exposures"], 2)
        self.scan(packages=(("libz", "1.2.0"),), day=1)
        self.assertEqual(self.summary(), {"day": 1, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 300})

    def test_R25_exploited_open_counts_only_open(self):
        self.seed()
        self.post("/advisories/A1/exploited", FEED, {"day": 1})
        self.scan(packages=(("libz", "1.2.0"),), day=2)
        self.assertEqual(self.summary(), {"day": 2, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})

    def test_R25_two_advisories_same_deployment(self):
        self.seed()
        self.advisory(aid="A2", severity=95, day=0)
        self.assertEqual(self.summary()["open_exposures"], 2)
        self.assertEqual(self.summary()["risk"], 3 * 75 + 3 * 95)


class Plans(DomainCase):
    def world(self, running=("d1", "d2", "d3"), extra_versions=("1.1.0", "1.2.0", "1.3.0")):
        """libz 1.0.0 + extra versions released; A1 [1.0.0,1.2.0); named deployments run 1.0.0."""
        self.release(version="1.0.0")
        for v in extra_versions:
            self.release(version=v)
        self.advisory()
        for d in running:
            self.scan(dep=d)

    def upgrades(self, **kw):
        st, body = self.plan(**kw)
        self.assertEqual(st, 201, body)
        self.assertEqual(set(body["plan"]), {"day", "slots", "upgrades"})
        self.assertEqual((body["plan"]["day"], body["plan"]["slots"]), (kw.get("day", 0), kw.get("slots", 10)))
        return body["plan"]["upgrades"]

    def check_plan(self, upgrades, day, slots, state, released, advisories):
        """state: dep -> {"windows":[...], "pkgs":{pkg:ver}}; advisories: list of (pkg, ranges)."""
        self.assertLessEqual(len(upgrades), slots)
        seen = set()
        for u in upgrades:
            self.assertEqual(set(u), {"deployment_id", "package", "version"})
            d, p, v = u["deployment_id"], u["package"], u["version"]
            self.assertNotIn((d, p), seen)
            seen.add((d, p))
            self.assertIn(day % 7, state[d]["windows"], u)
            self.assertIn(p, state[d]["pkgs"], u)
            self.assertIn(v, released[p], u)
            self.assertGreater(ver(v), ver(state[d]["pkgs"][p]), u)
        if len(upgrades) < slots:
            for d, s in state.items():
                if day % 7 not in s["windows"]:
                    continue
                for p, cur in s["pkgs"].items():
                    if (d, p) in seen:
                        continue
                    for apkg, rngs in advisories:
                        if apkg == p and inside(cur, rngs):
                            closers = [v for v in released[p] if ver(v) > ver(cur) and not inside(v, rngs)]
                            self.assertEqual(closers, [], "plan left %s/%s closable with a free slot" % (d, p))

    def test_R24_shape_and_slots_bounds(self):
        st, body = self.plan(day=3, slots=0)
        self.assertEqual((st, body), (201, {"plan": {"day": 3, "slots": 0, "upgrades": []}}))
        self.assertEqual(self.plan(day=3, slots=1000, key="a")[0], 409)       # already planned
        self.assertEqual(self.plan(day=4, slots=1000)[0], 201)
        for s in (-1, 1001, "5", 2.5, None, True):
            with self.subTest(slots=s):
                self.assertErr(self.post("/plans", OPS, {"day": 5, "slots": s}), 422, "validation_failed")

    def test_R24_already_planned(self):
        self.assertEqual(self.plan(day=2)[0], 201)
        self.assertErr(self.plan(day=2, slots=1), 409, "already_planned")
        self.assertEqual(self.plan(day=3)[0], 201)

    def test_R24_stale_plan_day(self):
        self.release(day=9)
        self.assertErr(self.plan(day=8), 409, "stale_time")
        self.assertEqual(self.plan(day=9)[0], 201)
        self.assertEqual(self.get("/summary", OPS)[1]["day"], 9)
        self.assertEqual(self.plan(day=12)[0], 201)
        self.assertEqual(self.get("/summary", OPS)[1]["day"], 12)

    def test_R3_only_deployments_with_window_on_plan_day(self):
        self.world()                                         # d1 [0,3]  d2 [1]  d3 all
        ups = self.upgrades(day=7, slots=10)                # 7 % 7 == 0
        self.assertEqual(sorted(u["deployment_id"] for u in ups), ["d1", "d3"])
        ups = self.upgrades(day=8, slots=10)                # 1
        self.assertEqual(sorted(u["deployment_id"] for u in ups), ["d2", "d3"])
        ups = self.upgrades(day=13, slots=10)               # 6
        self.assertEqual(sorted(u["deployment_id"] for u in ups), ["d3"])

    def test_R3_upgrade_closes_exposure_and_is_released_and_newer(self):
        self.world(extra_versions=("1.1.0", "1.2.0"))
        ups = self.upgrades(day=0, slots=1)
        self.assertEqual(len(ups), 1)
        u = ups[0]
        self.assertIn(u["deployment_id"], ("d1", "d3"))
        self.assertEqual((u["package"], u["version"]), ("libz", "1.2.0"))

    def test_R3_unreleased_versions_never_used(self):
        self.release(version="1.0.0")
        self.release(version="1.5.0")
        self.advisory(ranges=[{"introduced": None, "fixed": "1.4.0"}])
        self.scan(dep="d1")
        ups = self.upgrades(day=0, slots=5)
        self.assertEqual([(u["deployment_id"], u["version"]) for u in ups], [("d1", "1.5.0")])

    def test_R3_no_upgrade_to_same_or_older_version(self):
        self.release(version="1.0.0")
        self.release(version="0.5.0")
        self.advisory(ranges=ANY)
        self.scan(dep="d1")
        self.assertEqual(self.upgrades(day=0, slots=5), [])

    def test_R3_only_packages_the_deployment_runs(self):
        self.release(version="1.0.0")
        self.release(version="1.2.0")
        self.release(package="libq", version="1.0.0")
        self.release(package="libq", version="1.1.0")
        self.advisory(aid="Q", package="libq", ranges=ANY)
        self.advisory()
        self.scan(dep="d1", packages=(("libz", "1.0.0"),))
        ups = self.upgrades(day=0, slots=5)
        self.assertEqual([(u["package"]) for u in ups], ["libz"])

    def test_R3_one_upgrade_per_deployment_and_package(self):
        self.release(version="1.0.0")
        for v in ("1.1.0", "1.2.0", "1.3.0"):
            self.release(version=v)
        self.advisory(aid="A1", ranges=[{"introduced": "1.0.0", "fixed": "1.1.0"}])
        self.advisory(aid="A2", ranges=[{"introduced": "1.0.0", "fixed": "1.2.0"}])
        self.advisory(aid="A3", ranges=[{"introduced": None, "fixed": "1.3.0"}])
        self.scan(dep="d1")
        ups = self.upgrades(day=0, slots=10)
        self.assertEqual(len(ups), 1)
        self.assertIn(ups[0]["version"], ("1.1.0", "1.2.0", "1.3.0"))

    def test_R3_R4_slots_limit_and_use_all_slots_when_closable(self):
        self.world()
        released = {"libz": ["1.0.0", "1.1.0", "1.2.0", "1.3.0"]}
        state = {"d1": {"windows": [0, 3], "pkgs": {"libz": "1.0.0"}}, "d2": {"windows": [1], "pkgs": {"libz": "1.0.0"}},
                 "d3": {"windows": list(range(7)), "pkgs": {"libz": "1.0.0"}}}
        for day, slots, want in ((7, 0, 0), (14, 1, 1), (21, 2, 2), (28, 3, 2), (35, 50, 2)):
            with self.subTest(slots=slots):
                ups = self.upgrades(day=day, slots=slots)
                self.check_plan(ups, day, slots, state, released, [("libz", R12)])
                self.assertEqual(len(ups), want)

    def test_R4_many_pairs(self):
        pkgs = ["pa", "pb", "pc", "pd", "pe"]
        for p in pkgs:
            self.release(package=p, version="1.0.0")
            self.release(package=p, version="2.0.0")
            self.advisory(aid="V-" + p, package=p, ranges=[{"introduced": None, "fixed": "2.0.0"}])
        self.scan(dep="d3", packages=[(p, "1.0.0") for p in pkgs])
        self.scan(dep="d1", packages=[(p, "1.0.0") for p in pkgs[:2]])
        ups = self.upgrades(day=0, slots=3)
        self.assertEqual(len(ups), 3)
        ups = self.upgrades(day=7, slots=7)                  # d1 + d3 eligible: 2 + 5 pairs
        self.assertEqual(len(ups), 7)
        self.assertEqual({(u["deployment_id"], u["package"]) for u in ups}, {("d1", "pa"), ("d1", "pb")} | {("d3", p) for p in pkgs})
        self.assertTrue(all(u["version"] == "2.0.0" for u in ups))
        ups = self.upgrades(day=14, slots=1000)
        self.assertEqual(len(ups), 7)

    def test_R4_second_plan_after_scan_has_nothing_to_close(self):
        self.world(running=("d1",))
        ups = self.upgrades(day=0, slots=5)
        self.assertEqual([(u["deployment_id"], u["package"]) for u in ups], [("d1", "libz")])
        self.scan(packages=(("libz", ups[0]["version"]),), day=1)
        self.assertEqual(self.exp_list(), [])
        self.assertEqual(self.upgrades(day=7, slots=5), [])

    def test_R24_plan_changes_nothing_a_deployment_runs(self):
        self.world(running=("d1",))
        before = (self.dep(), self.exp_list(), self.summary())
        self.upgrades(day=0, slots=5)
        after = (self.dep(), self.exp_list(), self.summary())
        self.assertEqual(before, after)
        self.assertEqual(self.exp_list()[0]["version"], "1.0.0")

    def test_R3_only_open_exposure_upgrades_skip_fixed_deployments(self):
        self.world(running=("d1",))
        self.scan(dep="d3", packages=(("libz", "1.3.0"),))
        ups = self.upgrades(day=0, slots=5)
        self.assertEqual({u["deployment_id"] for u in ups}, {"d1"})

    def test_R3_R4_plan_legal_with_multiple_packages_and_advisories(self):
        released = {"libz": ["1.0.0", "1.1.0", "1.2.0"], "libq": ["2.0.0", "2.1.0", "3.0.0"]}
        for p, vs in released.items():
            for v in vs:
                self.release(package=p, version=v)
        advs = [("libz", R12), ("libq", [{"introduced": "2.0.0", "fixed": "2.1.0"}]),
                ("libq", [{"introduced": "2.0.0", "fixed": "3.0.0"}])]
        for i, (p, r) in enumerate(advs):
            self.advisory(aid="M%d" % i, package=p, ranges=r)
        state = {}
        for d, (crit, wins) in {"d1": (3, [0, 3]), "d2": (2, [1]), "d3": (4, list(range(7)))}.items():
            pk = {"libz": "1.0.0", "libq": "2.0.0"} if d != "d2" else {"libz": "1.1.0", "libq": "2.1.0"}
            state[d] = {"windows": wins, "pkgs": pk}
            self.scan(dep=d, packages=sorted(pk.items()))
        day = 0
        for slots in (0, 1, 2, 3, 4, 100):
            with self.subTest(slots=slots):
                ups = self.upgrades(day=day, slots=slots)
                self.check_plan(ups, day, slots, state, released, advs)
            day += 1
        ups = self.upgrades(day=8, slots=100)             # day 8 % 7 == 1: d2 and d3 eligible
        self.check_plan(ups, 8, 100, state, released, advs)
        self.assertIn(("d2", "libq"), {(u["deployment_id"], u["package"]) for u in ups})

    def test_R3_plan_uses_changed_windows_but_not_old(self):
        self.world(running=("d1",))
        self.post("/deployments/d1/changes", OPS, {"day": 0, "windows": [2]})
        self.assertEqual(self.upgrades(day=0, slots=5), [])      # 0 no longer a window
        self.assertEqual(len(self.upgrades(day=2, slots=5)), 1)

    def test_R24_plan_does_not_open_or_close_exposures(self):
        self.world(running=("d1", "d3"))
        n = len(self.exp_list())
        self.upgrades(day=0, slots=5)
        self.assertEqual(len(self.exp_list()), n)


if __name__ == "__main__":
    unittest.main()
