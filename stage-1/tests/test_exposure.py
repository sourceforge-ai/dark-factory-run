"""W2 unit tests for app.exposure: fix_by, weight, Engine (R2, R5, R17-R19, R22, R25, R31, R32, D3).

Engine API (also in ARCHITECTURE.md): all state in engine.state (plain JSON dict).
  Engine(state=None); add_deployment(dep_id, team_id, criticality, windows); record_release(package, version, day);
  apply_scan(dep_id, day, packages{pkg: ver}); publish_advisory(adv{advisory_id,package,ranges,severity,likelihood}, day);
  flag_exploited(adv_id, day); change(dep_id, day, criticality=None, windows=None);
  open_exposures(day) -> sorted list of section-9 dicts, overdue judged against `day`;
  summary(day) -> {"day","open_exposures","overdue","exploited_open","risk"};
  planner_deployments() / planner_releases() / planner_advisories() -> plain planner shapes.
"""
import copy
import json
import unittest

from app import exposure as ex

R12 = [{"introduced": "1.0.0", "fixed": "1.2.0"}]


def adv(aid="A1", package="libz", ranges=None, severity=75, likelihood=100):
    return {"advisory_id": aid, "package": package, "ranges": ranges if ranges is not None else R12,
            "severity": severity, "likelihood": likelihood}


def xp(dep, aid, pkg, ver, opened, fix_by, exploited=False, overdue=False):
    return {"deployment_id": dep, "advisory_id": aid, "package": pkg, "version": ver,
            "opened_day": opened, "fix_by": fix_by, "exploited": exploited, "overdue": overdue}


def engine():
    e = ex.Engine()
    e.add_deployment("d1", "t1", 3, [0, 3])
    e.add_deployment("d2", "t1", 2, [1])
    e.add_deployment("d3", "t2", 4, [0, 1, 2, 3, 4, 5, 6])
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        e.record_release("libz", v, 0)
    return e


class FixBy(unittest.TestCase):
    def test_R5_boundaries(self):
        table = [(100, 7), (90, 7), (89, 30), (70, 30), (69, 90), (40, 90), (39, 180), (1, 180), (0, 180)]
        for sev, add in table:
            with self.subTest(sev=sev):
                self.assertEqual(ex.fix_by(10, sev), 10 + add)
        self.assertEqual(ex.fix_by(0, 90), 7)
        self.assertEqual(ex.fix_by(1000, 0), 1180)


class Weight(unittest.TestCase):
    def test_R25_factors(self):
        self.assertEqual(ex.weight(3, 75, None, 30, 5), 225)
        self.assertEqual(ex.weight(3, 75, 5, 30, 4), 225)         # exploited later than d
        self.assertEqual(ex.weight(3, 75, 5, 30, 5), 2250)        # exploited_day <= d
        self.assertEqual(ex.weight(3, 75, 5, 30, 30), 2250)       # d == fix_by: not overdue
        self.assertEqual(ex.weight(3, 75, None, 30, 31), 225 * 5)
        self.assertEqual(ex.weight(3, 75, 0, 30, 31), 225 * 50)
        self.assertEqual(ex.weight(5, 0, None, 1, 100), 0)
        self.assertEqual(ex.weight(1, 100, None, 7, 0), 100)

    def test_R25_exploited_day_zero_counts(self):
        self.assertEqual(ex.weight(2, 10, 0, 50, 0), 200)


class Opening(unittest.TestCase):
    def test_R22_scan_opens_exposure(self):
        e = engine()
        e.publish_advisory(adv(), 1)
        self.assertEqual(e.open_exposures(1), [])
        e.apply_scan("d1", 4, {"libz": "1.0.0"})
        self.assertEqual(e.open_exposures(4), [xp("d1", "A1", "libz", "1.0.0", 4, 34)])

    def test_R17_publication_opens_for_running_deployments(self):
        e = engine()
        e.apply_scan("d1", 2, {"libz": "1.1.0"})
        e.apply_scan("d3", 2, {"libz": "1.2.0"})                  # outside range
        e.publish_advisory(adv(severity=95), 5)
        self.assertEqual(e.open_exposures(5), [xp("d1", "A1", "libz", "1.1.0", 5, 12)])

    def test_R17_advisory_for_package_with_no_releases(self):
        e = ex.Engine()
        e.add_deployment("d1", "t1", 3, [0])
        e.publish_advisory(adv(package="nothing", ranges=[{"introduced": None, "fixed": None}]), 0)
        self.assertEqual(e.open_exposures(0), [])
        self.assertEqual(e.summary(0), {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})

    def test_R32_release_alone_opens_nothing(self):
        e = engine()
        e.publish_advisory(adv(), 0)
        e.apply_scan("d1", 0, {"libz": "1.0.0"})
        e.record_release("libz", "1.0.5", 3)
        self.assertEqual(len(e.open_exposures(3)), 1)

    def test_R2_other_package_and_empty_scan(self):
        e = engine()
        e.record_release("libq", "1.0.0", 0)
        e.publish_advisory(adv(), 0)
        e.apply_scan("d1", 1, {"libq": "1.0.0"})
        self.assertEqual(e.open_exposures(1), [])
        e.apply_scan("d1", 2, {})
        self.assertEqual(e.open_exposures(2), [])

    def test_R2_range_boundaries_and_multiple_ranges(self):
        e = engine()
        for v in ("0.9.9", "1.9.0", "1.10.0", "2.0.0"):
            e.record_release("libz", v, 0)
        e.publish_advisory(adv(aid="M", ranges=[{"introduced": "0.9.9", "fixed": "1.0.0"}, {"introduced": "1.10.0", "fixed": None}]), 0)
        want = {"0.9.9": 1, "1.0.0": 0, "1.9.0": 0, "1.10.0": 1, "2.0.0": 1}
        for v, n in want.items():
            with self.subTest(v=v):
                e.apply_scan("d1", 1, {"libz": v})
                self.assertEqual(len(e.open_exposures(1)), n)

    def test_R2_two_advisories_same_package_and_ordering(self):
        e = engine()
        for aid in ("B", "A10", "A2", "A1", "a"):
            e.publish_advisory(adv(aid=aid), 0)
        for d in ("d3", "d1", "d2"):
            e.apply_scan(d, 0, {"libz": "1.0.0"})
        got = [(x["deployment_id"], x["advisory_id"]) for x in e.open_exposures(0)]
        self.assertEqual(got, [(d, a) for d in ("d1", "d2", "d3") for a in ("A1", "A10", "A2", "B", "a")])


class Closing(unittest.TestCase):
    def test_R19_closes_on_upgrade_removal_and_reopens_as_new(self):
        e = engine()
        e.publish_advisory(adv(), 0)
        e.apply_scan("d1", 0, {"libz": "1.0.0"})
        e.apply_scan("d1", 3, {"libz": "1.2.0"})
        self.assertEqual(e.open_exposures(3), [])
        e.apply_scan("d1", 10, {"libz": "1.1.0"})
        self.assertEqual(e.open_exposures(10), [xp("d1", "A1", "libz", "1.1.0", 10, 40)])
        e.apply_scan("d1", 11, {})
        self.assertEqual(e.open_exposures(11), [])
        e.apply_scan("d1", 20, {"libz": "1.0.0"})
        self.assertEqual(e.open_exposures(20), [xp("d1", "A1", "libz", "1.0.0", 20, 50)])

    def test_D3_version_change_still_in_range_keeps_exposure(self):
        e = engine()
        e.publish_advisory(adv(), 1)
        e.apply_scan("d1", 1, {"libz": "1.0.0"})
        e.apply_scan("d1", 5, {"libz": "1.1.0"})
        self.assertEqual(e.open_exposures(5), [xp("d1", "A1", "libz", "1.1.0", 1, 31)])

    def test_R19_rescan_same_keeps_opened_day(self):
        e = engine()
        e.publish_advisory(adv(), 0)
        e.apply_scan("d1", 0, {"libz": "1.0.0"})
        e.apply_scan("d1", 9, {"libz": "1.0.0"})
        self.assertEqual(e.open_exposures(9)[0]["opened_day"], 0)

    def test_R19_scan_only_affects_that_deployment(self):
        e = engine()
        e.publish_advisory(adv(), 0)
        e.apply_scan("d1", 0, {"libz": "1.0.0"})
        e.apply_scan("d2", 0, {"libz": "1.0.0"})
        e.apply_scan("d1", 1, {})
        self.assertEqual([x["deployment_id"] for x in e.open_exposures(1)], ["d2"])


class Flags(unittest.TestCase):
    def test_R31_exploited_flag_on_open_and_later(self):
        e = engine()
        e.publish_advisory(adv(), 0)
        e.apply_scan("d1", 0, {"libz": "1.0.0"})
        self.assertFalse(e.open_exposures(0)[0]["exploited"])
        e.flag_exploited("A1", 2)
        self.assertTrue(e.open_exposures(2)[0]["exploited"])
        e.apply_scan("d3", 3, {"libz": "1.0.0"})
        self.assertTrue(all(x["exploited"] for x in e.open_exposures(3)))
        self.assertEqual(e.planner_advisories()["A1"]["exploited_day"], 2)

    def test_R22_overdue_strict(self):
        e = engine()
        e.publish_advisory(adv(), 0)             # fix_by 30
        e.apply_scan("d1", 0, {"libz": "1.0.0"})
        self.assertFalse(e.open_exposures(30)[0]["overdue"])
        self.assertTrue(e.open_exposures(31)[0]["overdue"])
        self.assertEqual(e.open_exposures(31)[0]["fix_by"], 30)

    def test_R5_fix_by_unchanged_by_change_and_flag(self):
        e = engine()
        e.publish_advisory(adv(), 0)
        e.apply_scan("d1", 0, {"libz": "1.0.0"})
        e.change("d1", 5, criticality=5, windows=[2])
        e.flag_exploited("A1", 6)
        e.apply_scan("d1", 7, {"libz": "1.1.0"})
        x = e.open_exposures(7)[0]
        self.assertEqual((x["opened_day"], x["fix_by"]), (0, 30))


class Summary(unittest.TestCase):
    def setUp(self):
        self.e = engine()
        self.e.publish_advisory(adv(), 0)
        self.e.apply_scan("d1", 0, {"libz": "1.0.0"})

    def test_R25_basic_and_exploited_and_overdue(self):
        e = self.e
        self.assertEqual(e.summary(0), {"day": 0, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 225})
        e.flag_exploited("A1", 1)
        self.assertEqual(e.summary(1), {"day": 1, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 2250})
        self.assertEqual(e.summary(30)["risk"], 2250)
        self.assertEqual(e.summary(31), {"day": 31, "open_exposures": 1, "overdue": 1, "exploited_open": 1, "risk": 11250})

    def test_R25_criticality_as_of_day(self):
        e = self.e
        e.change("d1", 20, criticality=1)
        self.assertEqual(e.summary(15)["risk"], 225)
        self.assertEqual(e.summary(20)["risk"], 75)
        self.assertEqual(e.summary(25)["risk"], 75)

    def test_R25_sum_and_closing(self):
        e = self.e
        e.apply_scan("d3", 0, {"libz": "1.0.0"})
        e.publish_advisory(adv(aid="A2", severity=95), 0)
        self.assertEqual(e.summary(0)["open_exposures"], 4)
        self.assertEqual(e.summary(0)["risk"], 75 * (3 + 4) + 95 * (3 + 4))
        e.apply_scan("d1", 1, {"libz": "1.2.0"})
        e.apply_scan("d3", 1, {"libz": "1.2.0"})
        self.assertEqual(e.summary(1), {"day": 1, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})

    def test_R25_exploited_open_counts_open_only(self):
        e = self.e
        e.flag_exploited("A1", 0)
        e.apply_scan("d1", 1, {"libz": "1.2.0"})
        self.assertEqual(e.summary(1)["exploited_open"], 0)


class Change(unittest.TestCase):
    def test_R21_change_updates_planner_view(self):
        e = engine()
        e.change("d1", 3, criticality=5)
        d = e.planner_deployments()["d1"]
        self.assertEqual((d["criticality"], sorted(d["windows"])), (5, [0, 3]))
        e.change("d1", 4, windows=[6])
        d = e.planner_deployments()["d1"]
        self.assertEqual((d["criticality"], d["windows"]), (5, [6]))
        e.change("d1", 5, criticality=2, windows=[1, 2])
        d = e.planner_deployments()["d1"]
        self.assertEqual((d["criticality"], sorted(d["windows"])), (2, [1, 2]))


class PlannerViews(unittest.TestCase):
    def test_shapes(self):
        e = engine()
        e.publish_advisory(adv(severity=60), 0)
        e.apply_scan("d1", 0, {"libz": "1.0.0"})
        self.assertEqual(e.planner_deployments()["d1"], {"criticality": 3, "windows": e.planner_deployments()["d1"]["windows"],
                                                         "packages": {"libz": "1.0.0"}})
        self.assertEqual(sorted(e.planner_deployments()["d1"]["windows"]), [0, 3])
        self.assertEqual(e.planner_deployments()["d2"]["packages"], {})
        self.assertEqual(set(e.planner_deployments()), {"d1", "d2", "d3"})
        self.assertEqual(e.planner_releases(), {"libz": ["1.0.0", "1.1.0", "1.2.0"]})
        self.assertEqual(e.planner_advisories(), {"A1": {"package": "libz", "ranges": R12, "severity": 60, "exploited_day": None}})

    def test_releases_sorted_numerically(self):
        e = ex.Engine()
        for v in ("1.10.0", "1.2.0", "1.9.0", "0.1.0"):
            e.record_release("p", v, 0)
        self.assertEqual(e.planner_releases(), {"p": ["0.1.0", "1.2.0", "1.9.0", "1.10.0"]})


class PlainState(unittest.TestCase):
    def test_state_is_json_and_restorable(self):
        e = engine()
        e.publish_advisory(adv(), 0)
        e.apply_scan("d1", 0, {"libz": "1.0.0"})
        e.flag_exploited("A1", 2)
        e.change("d1", 3, criticality=4)
        snapshot = json.loads(json.dumps(e.state))
        e2 = ex.Engine(snapshot)
        self.assertEqual(e2.open_exposures(40), e.open_exposures(40))
        self.assertEqual(e2.summary(40), e.summary(40))
        self.assertEqual(e2.planner_deployments(), e.planner_deployments())
        e2.apply_scan("d1", 41, {"libz": "1.2.0"})        # restored engine keeps working
        self.assertEqual(e2.open_exposures(41), [])
        self.assertEqual(len(e.open_exposures(41)), 1)

    def test_engines_do_not_share_state(self):
        a, b = ex.Engine(), ex.Engine()
        a.add_deployment("d1", "t1", 3, [0])
        self.assertEqual(b.planner_deployments(), {})


if __name__ == "__main__":
    unittest.main()
