"""W4 black-box tests: POST /plans over HTTP (R3, R4, R32, R33; rules 3 and 4 of section 1)."""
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
            self.assertEqual(set(u), {"deployment_id", "ecosystem", "package", "version"})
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
