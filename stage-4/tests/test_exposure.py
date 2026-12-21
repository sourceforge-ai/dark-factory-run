"""W3 tests: exposures, GET /exposures, GET /summary (R29-R31, R34, R35, R44)."""
import unittest

from tests.helpers import ServerCase, FEED, SCANNER, OPS, T1, T2


class ExposureCase(ServerCase):
    def exps(self, token=OPS, query=""):
        st, body = self.get("/exposures" + query, token)
        self.assertEqual(st, 200, body)
        return body

    def ids(self, token=OPS, query=""):
        return [(e["deployment_id"], e["advisory_id"]) for e in self.exps(token, query)["exposures"]]

    def bump(self, day):
        """Raise the highest accepted day with an unrelated release."""
        self.assertEqual(self.release(package="bump-pkg", version="%d.0.0" % day, day=day)[0], 201)

    def releases(self, *versions, package="libz"):
        for v in versions:
            self.assertEqual(self.release(package=package, version=v)[0], 201)

    def sev_exposure(self, severity):
        self.releases("1.0.0")
        self.assertEqual(self.scan(day=0)[0], 200)
        self.assertEqual(self.advisory(severity=severity, day=10)[0], 201)
        es = self.exps()["exposures"]
        self.assertEqual(len(es), 1)
        return es[0]


class TestOpenClose(ExposureCase):
    def test_r29_advisory_publication_opens_for_running_deployment(self):
        self.releases("1.0.0", "1.2.0")
        self.assertEqual(self.scan(day=2)[0], 200)
        self.assertEqual(self.exps()["exposures"], [])
        self.assertEqual(self.advisory(day=5)[0], 201)
        self.assertEqual(self.exps(), {"exposures": [{
            "deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain", "package": "libz", "version": "1.0.0",
            "via": ["libz"], "opened_day": 5, "fix_by": 35, "exploited": False, "overdue": False,
            "accepted_until": None}], "has_more": False})

    def test_r29_scan_opens_exposure_on_scan_day(self):
        self.releases("1.0.0")
        self.assertEqual(self.advisory(day=1)[0], 201)
        self.assertEqual(self.exps()["exposures"], [])
        self.assertEqual(self.scan(day=4)[0], 200)
        e = self.exps()["exposures"][0]
        self.assertEqual((e["opened_day"], e["fix_by"], e["version"]), (4, 34, "1.0.0"))

    def test_r29_package_outside_range_or_other_package_not_exposed(self):
        self.releases("0.9.0", "1.0.0", "1.2.0")
        self.assertEqual(self.release(package="other", version="1.0.0")[0], 201)
        self.assertEqual(self.scan(packages=[("libz", "0.9.0"), ("other", "1.0.0")])[0], 200)
        self.assertEqual(self.scan(dep="d2", packages=[("libz", "1.2.0")])[0], 200)
        self.assertEqual(self.advisory()[0], 201)
        self.assertEqual(self.exps()["exposures"], [])

    def test_r29_range_bounds_introduced_inclusive_fixed_exclusive(self):
        self.releases("1.0.0", "1.2.0", "1.1.9")
        self.assertEqual(self.scan(dep="d1", packages=[("libz", "1.0.0")])[0], 200)
        self.assertEqual(self.scan(dep="d2", packages=[("libz", "1.2.0")])[0], 200)
        self.assertEqual(self.scan(dep="d3", packages=[("libz", "1.1.9")])[0], 200)
        self.assertEqual(self.advisory()[0], 201)
        self.assertEqual(self.ids(), [("d1", "A1"), ("d3", "A1")])

    def test_r29_open_ended_ranges_and_multiple_ranges(self):
        self.releases("0.1.0", "1.0.0", "2.0.0", "3.0.0")
        self.assertEqual(self.advisory(aid="B1", ranges=[{"introduced": None, "fixed": "1.0.0"}])[0], 201)
        self.assertEqual(self.advisory(aid="B2", ranges=[{"introduced": "2.0.0", "fixed": None}])[0], 201)
        self.assertEqual(self.advisory(aid="B3", ranges=[{"introduced": "0.1.0", "fixed": "0.5.0"},
                                                          {"introduced": "2.5.0", "fixed": "4.0.0"}])[0], 201)
        for dep, ver in (("d1", "0.1.0"), ("d2", "1.0.0"), ("d3", "3.0.0")):
            self.assertEqual(self.scan(dep=dep, packages=[("libz", ver)])[0], 200)
        self.assertEqual(self.ids(), [("d1", "B1"), ("d1", "B3"), ("d3", "B2"), ("d3", "B3")])

    def test_r29_numeric_version_compare_in_range(self):
        self.releases("1.9.0", "1.10.0")
        self.assertEqual(self.advisory(ranges=[{"introduced": "1.9.0", "fixed": "1.10.0"}])[0], 201)
        self.assertEqual(self.scan(dep="d1", packages=[("libz", "1.9.0")])[0], 200)
        self.assertEqual(self.scan(dep="d2", packages=[("libz", "1.10.0")])[0], 200)
        self.assertEqual(self.ids(), [("d1", "A1")])

    def test_r30_scan_to_fixed_version_closes_exposure(self):
        self.seed()
        self.assertEqual(self.ids(), [("d1", "A1")])
        self.assertEqual(self.scan(packages=[("libz", "1.2.0")], day=3)[0], 200)
        self.assertEqual(self.exps(), {"exposures": [], "has_more": False})

    def test_r30_scan_to_empty_list_closes_exposure(self):
        self.seed()
        self.assertEqual(self.scan(packages=[], day=3)[0], 200)
        self.assertEqual(self.exps()["exposures"], [])

    def test_r30_scan_replacing_package_closes_exposure(self):
        self.seed()
        self.assertEqual(self.release(package="other", version="1.0.0")[0], 201)
        self.assertEqual(self.scan(packages=[("other", "1.0.0")], day=3)[0], 200)
        self.assertEqual(self.exps()["exposures"], [])

    def test_r30_unchanged_scan_keeps_opened_day_and_fix_by(self):
        self.seed()
        self.assertEqual(self.scan(day=9)[0], 200)
        e = self.exps()["exposures"][0]
        self.assertEqual((e["opened_day"], e["fix_by"]), (0, 30))

    def test_r30_closed_then_holds_again_is_new_exposure(self):
        self.seed()
        self.assertEqual(self.scan(packages=[("libz", "1.2.0")], day=3)[0], 200)
        self.assertEqual(self.scan(packages=[("libz", "1.0.0")], day=8)[0], 200)
        e = self.exps()["exposures"][0]
        self.assertEqual((e["opened_day"], e["fix_by"]), (8, 38))

    def test_r30_d2_version_change_within_range_keeps_exposure(self):
        self.releases("1.0.0", "1.1.0", "1.2.0")
        self.assertEqual(self.advisory(day=0)[0], 201)
        self.assertEqual(self.scan(packages=[("libz", "1.0.0")], day=3)[0], 200)
        self.assertEqual(self.scan(packages=[("libz", "1.1.0")], day=6)[0], 200)
        es = self.exps()["exposures"]
        self.assertEqual(len(es), 1)
        self.assertEqual((es[0]["version"], es[0]["opened_day"], es[0]["fix_by"]), ("1.1.0", 3, 33))

    def test_r29_exposure_opens_per_advisory(self):
        self.releases("1.0.0")
        self.assertEqual(self.scan(day=0)[0], 200)
        self.assertEqual(self.advisory(aid="A1", day=1)[0], 201)
        self.assertEqual(self.advisory(aid="A2", day=2, severity=95)[0], 201)
        es = {e["advisory_id"]: e for e in self.exps()["exposures"]}
        self.assertEqual((es["A1"]["opened_day"], es["A1"]["fix_by"]), (1, 31))
        self.assertEqual((es["A2"]["opened_day"], es["A2"]["fix_by"]), (2, 9))

    def test_r29_refused_scan_changes_no_exposure(self):
        self.seed()
        self.assertErr(self.scan(packages=[("libz", "9.9.9")], day=5), 409, "unknown_release")
        self.assertEqual(self.ids(), [("d1", "A1")])
        self.assertEqual(self.exps()["exposures"][0]["opened_day"], 0)

    def test_r29_exposure_object_has_exactly_the_documented_keys(self):
        self.seed()
        e = self.exps()["exposures"][0]
        self.assertEqual(sorted(e), sorted(["deployment_id", "advisory_id", "ecosystem", "package", "version",
                                            "via", "opened_day", "fix_by", "exploited", "overdue", "accepted_until"]))


class TestFixBy(ExposureCase):
    def check(self, severity, delta):
        e = self.sev_exposure(severity)
        self.assertEqual((e["opened_day"], e["fix_by"]), (10, 10 + delta), "severity %d" % severity)

    def test_r29_sev_100(self): self.check(100, 7)
    def test_r29_sev_90(self): self.check(90, 7)
    def test_r29_sev_89(self): self.check(89, 30)
    def test_r29_sev_70(self): self.check(70, 30)
    def test_r29_sev_69(self): self.check(69, 90)
    def test_r29_sev_40(self): self.check(40, 90)
    def test_r29_sev_39(self): self.check(39, 180)
    def test_r29_sev_0(self): self.check(0, 180)

    def test_r29_exploited_flag_follows_advisory(self):
        self.seed()
        self.assertFalse(self.exps()["exposures"][0]["exploited"])
        st, _ = self.post("/advisories/A1/exploited", FEED, {"day": 2})
        self.assertEqual(st, 200)
        self.assertTrue(self.exps()["exposures"][0]["exploited"])

    def test_r29_overdue_is_strictly_after_fix_by(self):
        self.releases("1.0.0")
        self.assertEqual(self.scan(day=0)[0], 200)
        self.assertEqual(self.advisory(severity=90, day=0)[0], 201)  # fix_by 7
        self.bump(7)
        self.assertFalse(self.exps()["exposures"][0]["overdue"])
        self.bump(8)
        self.assertTrue(self.exps()["exposures"][0]["overdue"])

    def test_r5_criticality_change_does_not_move_fix_by(self):
        self.seed()
        st, _ = self.post("/deployments/d1/changes", OPS, {"day": 5, "criticality": 5})
        self.assertEqual(st, 200)
        e = self.exps()["exposures"][0]
        self.assertEqual((e["opened_day"], e["fix_by"]), (0, 30))

    def test_r29_late_scan_fix_by_counts_from_opened_day(self):
        self.releases("1.0.0")
        self.assertEqual(self.advisory(severity=95, day=0)[0], 201)
        self.assertEqual(self.scan(day=50)[0], 200)
        e = self.exps()["exposures"][0]
        self.assertEqual((e["opened_day"], e["fix_by"], e["overdue"]), (50, 57, False))


class TestListing(ExposureCase):
    def many(self):
        """d1 and d3 (different teams) exposed to A10, A2, a1 (string order)."""
        self.releases("1.0.0")
        for aid in ("a1", "A2", "A10"):
            self.assertEqual(self.advisory(aid=aid)[0], 201)
        for dep in ("d3", "d1", "d2"):
            self.assertEqual(self.scan(dep=dep)[0], 200)

    def test_r31_order_is_string_order_deployment_then_advisory(self):
        self.many()
        self.assertEqual(self.ids(), [("d1", "A10"), ("d1", "A2"), ("d1", "a1"),
                                      ("d2", "A10"), ("d2", "A2"), ("d2", "a1"),
                                      ("d3", "A10"), ("d3", "A2"), ("d3", "a1")])

    def test_r31_limit_and_has_more(self):
        self.many()
        b = self.exps(query="?limit=4")
        self.assertEqual(len(b["exposures"]), 4)
        self.assertTrue(b["has_more"])
        b = self.exps(query="?limit=9")
        self.assertEqual(len(b["exposures"]), 9)
        self.assertFalse(b["has_more"])
        b = self.exps(query="?limit=500")
        self.assertFalse(b["has_more"])

    def test_r31_default_limit_is_100(self):
        # 3 deployments x 40 advisories = 120 exposures
        self.releases("1.0.0")
        for i in range(40):
            self.assertEqual(self.advisory(aid="A%03d" % i)[0], 201)
        for dep in ("d1", "d2", "d3"):
            self.assertEqual(self.scan(dep=dep)[0], 200)
        b = self.exps()
        self.assertEqual(len(b["exposures"]), 100)
        self.assertTrue(b["has_more"])
        b = self.exps(query="?limit=1")
        self.assertEqual(len(b["exposures"]), 1)
        self.assertTrue(b["has_more"])

    def test_r31_after_is_strictly_after(self):
        self.many()
        self.assertEqual(self.ids(query="?after=d1/A2")[:2], [("d1", "a1"), ("d2", "A10")])
        self.assertEqual(self.ids(query="?after=d3/a1"), [])
        self.assertFalse(self.exps(query="?after=d3/a1")["has_more"])

    def test_r31_after_need_not_name_an_existing_exposure(self):
        self.many()
        self.assertEqual(self.ids(query="?after=d1/B")[:1], [("d1", "a1")])

    def test_r31_paging_walks_every_exposure_once(self):
        self.many()
        seen, after = [], None
        for _ in range(10):
            q = "?limit=2" + ("&after=" + after if after else "")
            b = self.exps(query=q)
            seen += [(e["deployment_id"], e["advisory_id"]) for e in b["exposures"]]
            if not b["has_more"]:
                break
            last = b["exposures"][-1]
            after = "%s/%s" % (last["deployment_id"], last["advisory_id"])
        self.assertEqual(seen, self.ids())
        self.assertEqual(len(seen), 9)

    def test_r31_deployment_filter(self):
        self.many()
        self.assertEqual(self.ids(query="?deployment_id=d2"), [("d2", "A10"), ("d2", "A2"), ("d2", "a1")])
        self.assertEqual(self.ids(query="?deployment_id=d2&limit=2&after=d2/A10"), [("d2", "A2"), ("d2", "a1")])

    def test_r31_deployment_without_exposures_is_empty_list(self):
        self.releases("1.0.0")
        self.assertEqual(self.exps(query="?deployment_id=d1"), {"exposures": [], "has_more": False})

    def test_r31_unknown_deployment_is_404(self):
        self.assertErr(self.get("/exposures?deployment_id=nope", OPS), 404, "not_found")
        self.assertErr(self.get("/exposures?deployment_id=nope", T1), 404, "not_found")

    def test_r31_other_teams_deployment_is_404_for_team(self):
        self.many()
        self.assertErr(self.get("/exposures?deployment_id=d3", T1), 404, "not_found")
        self.assertErr(self.get("/exposures?deployment_id=d1", T2), 404, "not_found")
        self.assertEqual(len(self.ids(token=T1, query="?deployment_id=d1")), 3)

    def test_r31_team_sees_only_own(self):
        self.many()
        self.assertEqual({d for d, _ in self.ids(token=T1)}, {"d1", "d2"})
        self.assertEqual(len(self.ids(token=T1)), 6)
        self.assertEqual({d for d, _ in self.ids(token=T2)}, {"d3"})
        self.assertEqual(len(self.ids(token=OPS)), 9)

    def test_r31_team_limit_and_has_more_only_count_own(self):
        self.many()
        b = self.exps(token=T2, query="?limit=3")
        self.assertEqual(len(b["exposures"]), 3)
        self.assertFalse(b["has_more"])

    def test_r31_limit_out_of_range_or_not_integer_is_422(self):
        for q in ("limit=0", "limit=501", "limit=-1", "limit=abc", "limit=", "limit=1.5", "limit=1e2"):
            self.assertErr(self.get("/exposures?" + q, OPS), 422, "validation_failed")

    def test_r31_after_malformed_is_422(self):
        for q in ("after=d1", "after=", "after=/", "after=d1/", "after=/A1", "after=d1/A1/x",
                  "after=d%201/A1", "after=d1/A%201"):
            self.assertErr(self.get("/exposures?" + q, OPS), 422, "validation_failed")

    def test_r44_unknown_query_parameter_is_422(self):
        self.assertErr(self.get("/exposures?foo=1", OPS), 422, "validation_failed")
        self.assertErr(self.get("/exposures?limit=5&bar=x", OPS), 422, "validation_failed")

    def test_r20_exposures_need_team_or_ops(self):
        self.assertErr(self.get("/exposures", None), 401, "unauthenticated")
        self.assertErr(self.get("/exposures", "wrong"), 401, "unauthenticated")
        self.assertErr(self.get("/exposures", FEED), 403, "forbidden")
        self.assertErr(self.get("/exposures", SCANNER), 403, "forbidden")

    def test_r18_forbidden_before_validation(self):
        self.assertErr(self.get("/exposures?limit=0", FEED), 403, "forbidden")


class TestSummary(ExposureCase):
    def summary(self):
        st, b = self.get("/summary", OPS)
        self.assertEqual(st, 200, b)
        return b

    def test_r35_empty_world(self):
        self.assertEqual(self.summary(), {"day": 0, "open_exposures": 0, "overdue": 0,
                                          "exploited_open": 0, "risk": 0})

    def test_r35_one_exposure_weight_is_criticality_times_severity(self):
        self.seed()  # d1 crit 3, severity 75
        self.assertEqual(self.summary(), {"day": 0, "open_exposures": 1, "overdue": 0,
                                          "exploited_open": 0, "risk": 225})

    def test_r34_exploited_multiplies_by_ten_from_exploited_day(self):
        self.seed()
        self.assertEqual(self.post("/advisories/A1/exploited", FEED, {"day": 1})[0], 200)
        self.assertEqual(self.summary(), {"day": 1, "open_exposures": 1, "overdue": 0,
                                          "exploited_open": 1, "risk": 2250})

    def test_r34_overdue_multiplies_by_five_strictly_after_fix_by(self):
        self.seed()  # fix_by 30
        self.bump(30)
        s = self.summary()
        self.assertEqual((s["day"], s["overdue"], s["risk"]), (30, 0, 225))
        self.bump(31)
        s = self.summary()
        self.assertEqual((s["day"], s["overdue"], s["risk"]), (31, 1, 1125))

    def test_r34_exploited_and_overdue(self):
        self.seed()
        self.assertEqual(self.post("/advisories/A1/exploited", FEED, {"day": 2})[0], 200)
        self.bump(31)
        self.assertEqual(self.summary(), {"day": 31, "open_exposures": 1, "overdue": 1,
                                          "exploited_open": 1, "risk": 11250})

    def test_r34_criticality_change_applies_from_change_day(self):
        self.seed()
        self.assertEqual(self.post("/deployments/d1/changes", OPS, {"day": 4, "criticality": 5})[0], 200)
        self.assertEqual(self.summary()["risk"], 5 * 75)
        self.assertEqual(self.post("/deployments/d1/changes", OPS, {"day": 6, "criticality": 1})[0], 200)
        self.assertEqual(self.summary()["risk"], 75)

    def test_r34_windows_change_does_not_alter_risk(self):
        self.seed()
        self.assertEqual(self.post("/deployments/d1/changes", OPS, {"day": 4, "windows": [2]})[0], 200)
        self.assertEqual(self.summary()["risk"], 225)

    def test_r35_sums_several_exposures(self):
        self.releases("1.0.0")
        self.assertEqual(self.advisory(aid="A1", severity=75)[0], 201)
        self.assertEqual(self.advisory(aid="A2", severity=10)[0], 201)
        self.assertEqual(self.scan(dep="d1")[0], 200)  # crit 3
        self.assertEqual(self.scan(dep="d3")[0], 200)  # crit 4
        self.assertEqual(self.post("/advisories/A2/exploited", FEED, {"day": 0})[0], 200)
        s = self.summary()
        self.assertEqual(s["open_exposures"], 4)
        self.assertEqual(s["exploited_open"], 2)
        self.assertEqual(s["risk"], 3 * 75 + 4 * 75 + 3 * 10 * 10 + 4 * 10 * 10)

    def test_r35_closed_exposure_leaves_summary(self):
        self.seed()
        self.assertEqual(self.scan(packages=[("libz", "1.2.0")], day=2)[0], 200)
        self.assertEqual(self.summary(), {"day": 2, "open_exposures": 0, "overdue": 0,
                                          "exploited_open": 0, "risk": 0})

    def test_r35_day_is_highest_accepted_day(self):
        self.seed()
        self.bump(12)
        self.assertEqual(self.summary()["day"], 12)
        self.assertEqual(self.release(package="stale", version="1.0.0", day=3)[0], 409)
        self.assertEqual(self.summary()["day"], 12)

    def test_r20_summary_ops_only(self):
        self.assertErr(self.get("/summary", None), 401, "unauthenticated")
        self.assertErr(self.get("/summary", T1), 403, "forbidden")
        self.assertErr(self.get("/summary", FEED), 403, "forbidden")
        self.assertErr(self.get("/summary", SCANNER), 403, "forbidden")


if __name__ == "__main__":
    unittest.main()
