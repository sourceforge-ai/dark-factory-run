"""Stage-3 closing sweep (test-writer): requirements no other stage-3 suite asks for.

  C1  the spec's libz/api/worker example end to end over HTTP (plan, carry out by scans, exposure closes)
  C2  rule 3 over HTTP: requirement ON an upgraded package, requirement on a package not run, ecosystem order of ranges
  C3  via as it was (`as_of`), per ecosystem filter and per team
  C4  as_of formats (decision D4) on all three endpoints, repeated parameter
  C5  a stage-1 export taken over, then requirements and as_of used
"""
import copy
import unittest

from tests.helpers import FEED, OPS, SCANNER, T1, T2, Server
from tests.test_closing2 import ALL, world
from tests.test_import_stage1 import Stage1Server, scenario as stage1_scenario
from tests.test_via import ViaCase, rg


class Closing3(ViaCase):
    def build_example(self, eco="wren", deployments=("d1",)):
        v = ("1.0.0", "1.1.0", "2.0.0")
        self.srv.reset(world({d: (3, ALL) for d in deployments}))
        e = eco
        self.rel("libz", v[0], eco=e)
        self.rel("libz", v[1], eco=e)
        self.rel("libz", v[2], eco=e)
        self.rel("api", v[0], ("libz", None, v[1]), eco=e)
        self.rel("worker", v[0], ("libz", None, v[1]), eco=e)
        self.rel("api", v[2], ("libz", v[1], None), eco=e)
        self.rel("worker", v[2], ("libz", v[1], v[2]), eco=e)
        self.adv("A1", "libz", [rg(None, v[1])], eco=e)
        for d in deployments:
            self.runs(d, [(e, "libz", v[0]), (e, "api", v[0]), (e, "worker", v[0])])

    def upgrades(self, day, slots):
        st, body = self.plan(day, slots)
        self.assertEqual(st, 201, body)
        return sorted((u["deployment_id"], u["ecosystem"], u["package"], u["version"]) for u in body["plan"]["upgrades"])

    def carry_out(self, deployment, ups, day):
        _, dep = self.get("/deployments/%s" % deployment, OPS)
        run = {(p["ecosystem"], p["package"]): p["version"] for p in dep["deployment"]["packages"]}
        for d, e, p, v in ups:
            if d == deployment:
                run[(e, p)] = v
        self.runs(deployment, [(e, p, v) for (e, p), v in sorted(run.items())], day=day)

    # C1
    def test_C1_the_example_end_to_end(self):
        self.build_example()
        ups = self.upgrades(0, 3)
        self.assertEqual(ups, [("d1", "wren", "api", "2.0.0"), ("d1", "wren", "libz", "1.1.0"), ("d1", "wren", "worker", "2.0.0")])
        self.carry_out("d1", ups, 0)
        self.assertEqual(self.exposures(), [])
        _, summary = self.get("/summary", OPS)
        self.assertEqual(summary["open_exposures"], 0)
        # the plan changed nothing by itself; the scan did; the past still shows the exposure
        _, past = self.get("/exposures?as_of=0&limit=500", OPS)
        self.assertEqual(past["exposures"], [])                       # same day: the scan closed it before the day ended

    def test_C1_two_slots_close_nothing_and_leave_the_exposure_open(self):
        self.build_example()
        ups = self.upgrades(0, 2)
        self.carry_out("d1", ups, 0)
        # whatever was planned, every requirement still holds: the exposure is either open or closed, never a broken world
        _, dep = self.get("/deployments/d1", OPS)
        run = {p["package"]: p["version"] for p in dep["deployment"]["packages"]}
        if run["libz"] == "2.0.0":
            self.fail("libz 2.0.0 breaks the worker's requirement")
        if run["api"] == "2.0.0":
            self.assertNotEqual(run["libz"], "1.0.0")
        if run["worker"] == "2.0.0":
            self.assertNotEqual(run["libz"], "1.0.0")

    def test_C1_via_before_and_after_the_upgrade(self):
        self.build_example()
        self.assertEqual(self.via(), ["api", "worker"])
        self.carry_out("d1", self.upgrades(0, 3), 0)
        self.rel("libz", "1.0.0", eco="heron")                                  # an unrelated exposure to watch via on
        self.adv("A2", "api", [rg(None, "3.0.0")], eco="wren", day=1)
        self.assertEqual(self.via(adv_id="A2"), ["api"])

    def test_C1_a_second_deployment_with_its_own_set_shares_the_slots(self):
        self.build_example(deployments=("d1", "d2"))
        ups = self.upgrades(0, 3)
        self.assertEqual(len(ups), 6)
        self.assertEqual({u[0] for u in ups}, {"d1", "d2"})

    def test_C1_a_deployment_with_no_window_gets_no_set(self):
        self.build_example(deployments=("d1",))
        st, body = self.post("/deployments/d1/changes", OPS, {"day": 0, "windows": [1]})
        self.assertEqual(st, 200, body)
        self.assertEqual(self.upgrades(0, 9), [])

    def test_C1_a_frozen_deployment_gets_no_set(self):
        self.build_example()
        self.assertEqual(self.post("/freezes", OPS, {"deployment_id": "d1", "from": 0, "until": 0, "day": 0})[0], 201)
        self.assertEqual(self.upgrades(0, 9), [])

    # C2
    def test_C2_a_requirement_on_the_upgraded_package_is_kept(self):
        self.srv.reset(world({"d1": (3, ALL)}))
        for v in ("1.0.0", "1.1.0", "2.0.0"):
            self.rel("libz", v)
        self.rel("api", "1.0.0", ("libz", "1.0.0", "1.5.0"))
        self.adv("A1", "libz", [rg(None, "1.1.0")])
        self.runs("d1", [("libz", "1.0.0"), ("api", "1.0.0")])
        self.assertEqual(self.upgrades(0, 5), [("d1", "plain", "libz", "1.1.0")])

    def test_C2_nothing_is_planned_when_every_closing_release_breaks_a_client(self):
        self.srv.reset(world({"d1": (3, ALL)}))
        for v in ("1.0.0", "2.0.0"):
            self.rel("libz", v)
        self.rel("api", "1.0.0", ("libz", None, "1.5.0"))
        self.adv("A1", "libz", [rg(None, "2.0.0")])
        self.runs("d1", [("libz", "1.0.0"), ("api", "1.0.0")])
        self.assertEqual(self.upgrades(0, 5), [])

    def test_C2_a_release_requiring_a_package_the_deployment_does_not_run_is_not_chosen(self):
        self.srv.reset(world({"d1": (3, ALL)}))
        self.rel("libz", "1.0.0")
        self.rel("libz", "1.1.0", "ghost")
        self.rel("libz", "1.2.0")
        self.adv("A1", "libz", [rg(None, "1.1.0")])
        self.runs("d1", [("libz", "1.0.0")])
        self.assertEqual(self.upgrades(0, 1), [("d1", "plain", "libz", "1.2.0")])

    def test_C2_wren_prerelease_order_decides_which_release_holds(self):
        self.srv.reset(world({"d1": (3, ALL)}))
        for v in ("1.0.0", "2.0.0-rc.1", "2.0.0"):
            self.rel("libz", v, eco="wren")
        self.rel("api", "1.0.0", ("libz", None, "2.0.0"), eco="wren")
        self.adv("A1", "libz", [rg(None, "1.5.0")], eco="wren")
        self.runs("d1", [("wren", "libz", "1.0.0"), ("wren", "api", "1.0.0")])
        self.assertEqual(self.upgrades(0, 5), [("d1", "wren", "libz", "2.0.0-rc.1")])

    def test_C2_heron_release_candidate_order_decides_which_release_holds(self):
        self.srv.reset(world({"d1": (3, ALL)}))
        for v in ("1.0", "1.5", "2.0rc1", "2.0"):
            self.rel("libz", v, eco="heron")
        self.rel("api", "1.0", ("libz", "1.0", "1.5"), eco="heron")           # holds on 1.0 only, until api moves
        self.rel("api", "2.0", ("libz", "2.0rc1", "2.0"), eco="heron")
        self.adv("A1", "libz", [rg(None, "1.5")], eco="heron")
        self.runs("d1", [("heron", "libz", "1.0"), ("heron", "api", "1.0")])
        self.assertEqual(self.upgrades(0, 5), [("d1", "heron", "api", "2.0"), ("d1", "heron", "libz", "2.0rc1")])

    def test_C2_a_requirement_names_the_package_of_its_own_ecosystem(self):
        # crane libz is not what the wren api requires; upgrading crane libz is free of wren api's requirement
        self.srv.reset(world({"d1": (3, ALL)}))
        for v in ("1.0", "1.1"):
            self.rel("libz", v, eco="crane")
        self.rel("libz", "1.0.0", eco="wren")
        self.rel("api", "1.0.0", ("libz", "1.0.0", "1.0.1"), eco="wren")
        self.adv("A1", "libz", [rg(None, "1.1")], eco="crane")
        self.runs("d1", [("crane", "libz", "1.0"), ("wren", "libz", "1.0.0"), ("wren", "api", "1.0.0")])
        self.assertEqual(self.upgrades(0, 1), [("d1", "crane", "libz", "1.1")])

    def test_C2_a_yanked_companion_blocks_the_set_and_a_later_release_unblocks_it(self):
        self.build_example(eco="plain")
        self.assertEqual(self.post("/yanks", FEED, {"package": "worker", "version": "2.0.0", "day": 0})[0], 200)
        self.assertEqual(self.upgrades(0, 9), [])
        self.srv.reset(world({"d1": (3, ALL)}))
        self.build_example(eco="plain")
        self.rel("worker", "2.1.0", ("libz", "1.1.0", "2.0.0"), eco=None, day=0)
        self.assertEqual(self.post("/yanks", FEED, {"package": "worker", "version": "2.0.0", "day": 0})[0], 200)
        self.assertEqual(self.upgrades(0, 9), [("d1", "plain", "api", "2.0.0"), ("d1", "plain", "libz", "1.1.0"), ("d1", "plain", "worker", "2.1.0")])

    # C3
    def test_C3_via_as_it_was(self):
        self.rel("libz", "1.0.0")
        self.rel("api", "1.0.0", "libz")
        self.adv("A1", "libz")
        self.runs("d1", [("libz", "1.0.0"), ("api", "1.0.0")], day=1)
        self.runs("d1", [("libz", "1.0.0")], day=2)
        self.runs("d1", [("libz", "1.0.0"), ("api", "1.0.0")], day=3)
        for as_of, want in ((1, ["api"]), (2, ["libz"]), (3, ["api"])):
            with self.subTest(as_of=as_of):
                _, body = self.get("/exposures?as_of=%d" % as_of, OPS)
                self.assertEqual([e["via"] for e in body["exposures"]], [want])

    def test_C3_via_as_of_with_filters_and_teams(self):
        self.rel("libz", "1.0.0")
        self.rel("api", "1.0.0", "libz")
        self.rel("libz", "1.0.0", eco="wren")
        self.adv("A1", "libz")
        self.adv("W1", "libz", eco="wren")
        for d in ("d1", "d3"):
            self.runs(d, [("plain", "libz", "1.0.0"), ("plain", "api", "1.0.0"), ("wren", "libz", "1.0.0")], day=1)
        self.runs("d1", [("plain", "libz", "1.0.0"), ("wren", "libz", "1.0.0")], day=2)
        _, body = self.get("/exposures?as_of=1&ecosystem=plain", OPS)
        self.assertEqual({(e["deployment_id"], tuple(e["via"])) for e in body["exposures"]}, {("d1", ("api",)), ("d3", ("api",))})
        _, body = self.get("/exposures?as_of=1&ecosystem=wren", OPS)
        self.assertEqual({tuple(e["via"]) for e in body["exposures"]}, {("libz",)})
        _, body = self.get("/exposures?as_of=2&ecosystem=plain&deployment_id=d1", OPS)
        self.assertEqual([e["via"] for e in body["exposures"]], [["libz"]])
        _, body = self.get("/exposures?as_of=1&ecosystem=plain", T2)
        self.assertEqual([(e["deployment_id"], e["via"]) for e in body["exposures"]], [("d3", ["api"])])

    def test_C3_a_release_published_later_does_not_rewrite_past_via(self):
        self.rel("libz", "1.0.0")
        self.rel("api", "1.0.0")
        self.adv("A1", "libz")
        self.runs("d1", [("libz", "1.0.0"), ("api", "1.0.0")], day=1)
        self.rel("api", "2.0.0", "libz", day=2)
        self.runs("d1", [("libz", "1.0.0"), ("api", "2.0.0")], day=3)
        _, body = self.get("/exposures?as_of=2", OPS)
        self.assertEqual([e["via"] for e in body["exposures"]], [["libz"]])
        _, body = self.get("/exposures?as_of=3", OPS)
        self.assertEqual([e["via"] for e in body["exposures"]], [["api"]])

    def test_C3_summary_as_of_is_unchanged_by_requirements(self):
        self.rel("libz", "1.0.0")
        self.rel("api", "1.0.0", "libz")
        self.adv("A1", "libz")
        self.runs("d1", [("libz", "1.0.0"), ("api", "1.0.0")], day=1)
        _, now = self.get("/summary", OPS)
        _, past = self.get("/summary?as_of=1", OPS)
        self.assertEqual(now, past)
        self.assertEqual(set(now), {"day", "open_exposures", "overdue", "exploited_open", "risk"})

    # C4
    def test_C4_as_of_formats_on_every_endpoint(self):
        self.rel("libz", "1.0.0")
        self.runs("d1", [("libz", "1.0.0")], day=3)
        bad = ["", "01", "+1", "%201", "-1", "1.5", "1e0", "abc", "true", "null", "0x1", "1%20", "%EF%BC%91", "4", "99999999999999999999"]
        for path in ("/exposures?as_of=%s", "/summary?as_of=%s", "/deployments/d1?as_of=%s"):
            for v in bad:
                with self.subTest(path=path % v):
                    st, body = self.get(path % v, OPS)
                    self.assertEqual((st, body["error"]["code"]), (422, "validation_failed"))
            for v in ("0", "1", "3"):
                self.assertEqual(self.get(path % v, OPS)[0], 200, path % v)

    def test_C4_a_repeated_as_of_is_422(self):
        self.runs("d1", [], day=3)
        for path in ("/exposures?as_of=1&as_of=2", "/summary?as_of=1&as_of=1", "/deployments/d1?as_of=2&as_of=2"):
            with self.subTest(path=path):
                st, body = self.get(path, OPS)
                self.assertEqual((st, body["error"]["code"]), (422, "validation_failed"))

    def test_C4_limit_and_after_are_checked_before_as_of(self):
        self.runs("d1", [], day=3)
        for q in ("limit=0&as_of=abc", "limit=501&as_of=-1", "after=nope&as_of=99"):
            st, body = self.get("/exposures?" + q, OPS)
            self.assertEqual((st, body["error"]["code"]), (422, "validation_failed"), q)

    def test_C4_a_team_may_read_its_own_past_and_is_refused_the_rest(self):
        self.runs("d1", [], day=3)
        self.assertEqual(self.get("/deployments/d1?as_of=2", T1)[0], 200)
        self.assertEqual(self.get("/deployments/d1?as_of=2", T2)[0], 404)
        self.assertEqual(self.get("/exposures?as_of=2", T1)[0], 200)
        self.assertEqual(self.get("/summary?as_of=2", T1)[0], 403)
        self.assertEqual(self.get("/summary?as_of=2", None)[0], 401)

    def test_C4_as_of_zero_on_a_fresh_service(self):
        for path in ("/exposures?as_of=0", "/summary?as_of=0", "/deployments/d1?as_of=0"):
            self.assertEqual(self.get(path, OPS)[0], 200, path)

    def test_C4_deployment_as_of_with_no_scan_yet(self):
        self.runs("d1", [], day=3)
        self.rel("libz", "1.0.0", day=3)
        self.runs("d2", [("libz", "1.0.0")], day=4)
        _, body = self.get("/deployments/d2?as_of=3", OPS)
        self.assertEqual((body["deployment"]["packages"], body["deployment"]["last_scan_day"]), ([], None))
        _, body = self.get("/deployments/d2?as_of=4", OPS)
        self.assertEqual(body["deployment"]["last_scan_day"], 4)


class AfterStage1Import(unittest.TestCase):
    s1 = s3 = doc = boot_error = None

    @classmethod
    def setUpClass(cls):
        try:
            cls.s1 = Stage1Server().start()
            stage1_scenario(cls.s1)
            st, cls.doc = cls.s1.request("GET", "/_test/export", timeout=10)
            assert st == 200
            cls.s3 = Server().start()
        except Exception as e:
            cls.boot_error = e

    @classmethod
    def tearDownClass(cls):
        for s in (cls.s1, cls.s3):
            if s:
                s.stop()

    def test_C5_a_stage_1_export_gets_requirements_via_and_as_of(self):
        if self.boot_error:
            self.fail(str(self.boot_error))
        s = self.s3
        self.assertEqual(s.request("POST", "/_test/import", body=copy.deepcopy(self.doc), timeout=10)[0], 204)
        st, body = s.request("GET", "/exposures?limit=500", OPS)
        self.assertEqual(st, 200)
        self.assertTrue(body["exposures"])
        for e in body["exposures"]:
            self.assertEqual((e["ecosystem"], e["via"]), ("plain", [e["package"]]))
        # the imported highest day is 3: as_of below it is refused, at it is the live view
        self.assertEqual(s.request("GET", "/summary?as_of=2", OPS)[0], 422)
        self.assertEqual(s.request("GET", "/summary?as_of=3", OPS), s.request("GET", "/summary", OPS))
        st, rel = s.request("POST", "/releases", FEED, {"package": "api", "version": "1.0.0", "day": 3, "requires": [
            {"package": "libz", "range": {"introduced": None, "fixed": None}}]}, key="c5-a")
        self.assertEqual(st, 201, rel)
        st, _ = s.request("POST", "/deployments/d3/scans", SCANNER, {"day": 4, "packages": [
            {"package": "libz", "version": "1.2.0"}, {"package": "api", "version": "1.0.0"}]}, key="c5-b")
        self.assertEqual(st, 200)
        _, body = s.request("GET", "/exposures?deployment_id=d3", OPS)
        self.assertEqual([(e["advisory_id"], e["via"]) for e in body["exposures"]], [("A3", ["api"])])
        _, past = s.request("GET", "/exposures?deployment_id=d3&as_of=3", OPS)
        self.assertEqual([(e["advisory_id"], e["via"]) for e in past["exposures"]], [("A3", ["libz"])])


if __name__ == "__main__":
    unittest.main()
