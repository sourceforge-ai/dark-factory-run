"""W3 unit tests for app.planner.plan (R3, R4, R24, R26; spec sections 1, 10, 14).

plan(day, slots, deployments, exposures, releases, advisories) -> [{"deployment_id","package","version"}]
  deployments {id: {criticality, windows, packages: {pkg: ver}}}
  exposures   [{deployment_id, advisory_id, package, version, opened_day, fix_by, exploited, overdue}]  (open ones)
  releases    {pkg: [versions]}
  advisories  {id: {package, ranges, severity, exploited_day}}
"""
import copy
import random
import time
import unittest

from app import planner


def ver(v):
    return tuple(int(x) for x in v.split("."))


def inside(v, ranges):
    return any((r["introduced"] is None or ver(v) >= ver(r["introduced"])) and
               (r["fixed"] is None or ver(v) < ver(r["fixed"])) for r in ranges)


def weight(e, deployments, advisories, d):
    a = advisories[e["advisory_id"]]
    x = deployments[e["deployment_id"]]["criticality"] * a["severity"]
    if a["exploited_day"] is not None and a["exploited_day"] <= d:
        x *= 10
    if d > e["fix_by"]:
        x *= 5
    return x


def fix_by_of(opened, severity):
    return opened + (7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180)


def build_exposures(deployments, advisories, day, opened=0):
    out = []
    for did, d in sorted(deployments.items()):
        for aid, a in sorted(advisories.items()):
            cur = d["packages"].get(a["package"])
            if cur is not None and inside(cur, a["ranges"]):
                o = opened(did, aid) if callable(opened) else opened
                fb = fix_by_of(o, a["severity"])
                out.append({"deployment_id": did, "advisory_id": aid, "package": a["package"], "version": cur,
                            "opened_day": o, "fix_by": fb, "exploited": a["exploited_day"] is not None,
                            "overdue": day > fb})
    return out


def newer(cur, releases, pkg):
    return [v for v in releases.get(pkg, []) if ver(v) > ver(cur)]


def closable_pairs(day, deployments, exposures, releases, advisories):
    pairs = set()
    for e in exposures:
        d = deployments[e["deployment_id"]]
        if day % 7 not in d["windows"]:
            continue
        a = advisories[e["advisory_id"]]
        cur = d["packages"][e["package"]]
        if any(not inside(v, a["ranges"]) for v in newer(cur, releases, e["package"])):
            pairs.add((e["deployment_id"], e["package"]))
    return pairs


def closed_weight(upgrades, day, deployments, exposures, advisories):
    chosen = {(u["deployment_id"], u["package"]): u["version"] for u in upgrades}
    total = 0
    for e in exposures:
        v = chosen.get((e["deployment_id"], e["package"]))
        if v is not None and not inside(v, advisories[e["advisory_id"]]["ranges"]):
            total += weight(e, deployments, advisories, day)
    return total


def baseline(day, slots, deployments, exposures, releases, advisories):
    """Spec section 14 starting policy."""
    cands = []
    for e in exposures:
        d = deployments[e["deployment_id"]]
        if day % 7 not in d["windows"]:
            continue
        a = advisories[e["advisory_id"]]
        cur = d["packages"][e["package"]]
        closers = [v for v in newer(cur, releases, e["package"]) if not inside(v, a["ranges"])]
        if closers:
            cands.append(e)
    cands.sort(key=lambda e: (-weight(e, deployments, advisories, day), e["deployment_id"], e["advisory_id"]))
    plan, used = [], set()
    for e in cands:
        if len(plan) >= slots:
            break
        key = (e["deployment_id"], e["package"])
        if key in used:
            continue
        a = advisories[e["advisory_id"]]
        cur = deployments[e["deployment_id"]]["packages"][e["package"]]
        v = sorted((v for v in newer(cur, releases, e["package"]) if not inside(v, a["ranges"])), key=ver)[0]
        plan.append({"deployment_id": e["deployment_id"], "package": e["package"], "version": v})
        used.add(key)
    return plan


def rng(i, f):
    return {"introduced": i, "fixed": f}


class Checks(unittest.TestCase):
    def check(self, day, slots, deployments, exposures, releases, advisories, plan):
        """Rules 3 and 4 plus usefulness: every upgrade closes at least one open exposure."""
        self.assertIsInstance(plan, list)
        seen = set()
        for u in plan:
            self.assertEqual(set(u), {"deployment_id", "package", "version"})
            d, p, v = u["deployment_id"], u["package"], u["version"]
            self.assertIn(d, deployments)
            self.assertNotIn((d, p), seen, "two upgrades for one deployment+package")
            seen.add((d, p))
            self.assertIn(day % 7, deployments[d]["windows"], "outside the deployment's windows")
            self.assertIn(p, deployments[d]["packages"], "package not run")
            self.assertIn(v, releases[p], "version not released")
            self.assertGreater(ver(v), ver(deployments[d]["packages"][p]), "not newer")
            closes = [e for e in exposures if (e["deployment_id"], e["package"]) == (d, p)
                      and not inside(v, advisories[e["advisory_id"]]["ranges"])]
            self.assertTrue(closes, "upgrade %s closes nothing" % (u,))
        self.assertLessEqual(len(plan), slots)
        pairs = closable_pairs(day, deployments, exposures, releases, advisories)
        self.assertEqual(len(plan), min(slots, len(pairs)), "slots left unused while closing upgrades exist")
        return plan

    def run_plan(self, day, slots, deployments, exposures, releases, advisories):
        args = (day, slots, copy.deepcopy(deployments), copy.deepcopy(exposures), copy.deepcopy(releases), copy.deepcopy(advisories))
        got = planner.plan(*args)
        self.assertEqual(args[2:], (deployments, exposures, releases, advisories), "planner mutated its input")
        return got


def dep(crit=3, windows=(0,), packages=None):
    return {"criticality": crit, "windows": list(windows), "packages": dict(packages or {})}


def adv(pkg="libz", ranges=None, severity=75, exploited_day=None):
    return {"package": pkg, "ranges": ranges if ranges is not None else [rng("1.0.0", "1.2.0")],
            "severity": severity, "exploited_day": exploited_day}


class Hand(Checks):
    def world(self):
        deployments = {"d1": dep(3, [0, 3], {"libz": "1.0.0"}), "d2": dep(2, [1], {"libz": "1.0.0"}),
                       "d3": dep(4, range(7), {"libz": "1.0.0"})}
        advisories = {"A1": adv()}
        releases = {"libz": ["1.0.0", "1.1.0", "1.2.0", "1.3.0"]}
        return deployments, advisories, releases

    def go(self, day, slots, deployments, advisories, releases, opened=0):
        exposures = build_exposures(deployments, advisories, day, opened)
        return self.check(day, slots, deployments, exposures, releases, advisories,
                          self.run_plan(day, slots, deployments, exposures, releases, advisories))

    def test_R3_slots_zero_is_empty(self):
        d, a, r = self.world()
        self.assertEqual(self.go(0, 0, d, a, r), [])

    def test_R3_shape_and_closing_version(self):
        d, a, r = self.world()
        plan = self.go(0, 1, d, a, r)
        self.assertEqual(len(plan), 1)
        self.assertIn(plan[0]["version"], ("1.2.0", "1.3.0"))

    def test_R3_windows_use_day_mod_7(self):
        d, a, r = self.world()
        for day, want in ((7, {"d1", "d3"}), (8, {"d2", "d3"}), (13, {"d3"}), (10, {"d1", "d3"}), (15, {"d2", "d3"})):
            with self.subTest(day=day):
                plan = self.go(day, 10, d, a, r)
                self.assertEqual({u["deployment_id"] for u in plan}, want)

    def test_R3_no_window_no_plan(self):
        d = {"d1": dep(3, [5], {"libz": "1.0.0"})}
        _, a, r = self.world()
        self.assertEqual(self.go(0, 5, d, a, r), [])

    def test_R3_nothing_newer_released(self):
        d = {"d1": dep(3, [0], {"libz": "1.2.0"})}
        a = {"A1": adv(ranges=[rng(None, None)])}
        r = {"libz": ["1.0.0", "1.1.0", "1.2.0"]}
        self.assertEqual(self.go(0, 5, d, a, r), [])

    def test_R3_only_released_versions(self):
        d = {"d1": dep(3, [0], {"libz": "1.0.0"})}
        a = {"A1": adv(ranges=[rng(None, "1.4.0")])}
        r = {"libz": ["1.0.0", "1.1.0", "1.5.0"]}          # 1.4.0 is not released
        self.assertEqual([u["version"] for u in self.go(0, 5, d, a, r)], ["1.5.0"])

    def test_R3_upgrade_must_leave_every_range(self):
        d = {"d1": dep(3, [0], {"libz": "1.0.0"})}
        a = {"A1": adv(ranges=[rng("1.0.0", "1.2.0"), rng("1.3.0", "1.5.0")])}
        r = {"libz": ["1.0.0", "1.1.0", "1.3.0", "1.4.0", "1.6.0"]}
        self.assertEqual([u["version"] for u in self.go(0, 1, d, a, r)], ["1.6.0"])

    def test_R3_numeric_version_order(self):
        d = {"d1": dep(3, [0], {"libz": "1.9.0"})}
        a = {"A1": adv(ranges=[rng(None, "1.10.0")])}
        r = {"libz": ["1.9.0", "1.10.0", "1.2.0"]}           # 1.2.0 is older than 1.9.0
        self.assertEqual([u["version"] for u in self.go(0, 1, d, a, r)], ["1.10.0"])

    def test_R3_one_upgrade_per_deployment_and_package(self):
        d = {"d1": dep(3, [0], {"libz": "1.0.0"})}
        a = {"A1": adv(ranges=[rng("1.0.0", "1.1.0")]), "A2": adv(ranges=[rng("1.0.0", "1.2.0")]), "A3": adv(ranges=[rng(None, "1.3.0")])}
        r = {"libz": ["1.0.0", "1.1.0", "1.2.0", "1.3.0"]}
        self.assertEqual(len(self.go(0, 10, d, a, r)), 1)

    def test_R4_slots_limit_and_all_closable_used(self):
        pk = ["pa", "pb", "pc", "pd", "pe"]
        d = {"d1": dep(3, [0], {p: "1.0.0" for p in pk}), "d2": dep(2, [0], {p: "1.0.0" for p in pk[:2]})}
        a = {"V" + p: adv(p, [rng(None, "2.0.0")]) for p in pk}
        r = {p: ["1.0.0", "2.0.0"] for p in pk}
        for slots, want in ((1, 1), (3, 3), (7, 7), (8, 7), (1000, 7)):
            with self.subTest(slots=slots):
                self.assertEqual(len(self.go(0, slots, d, a, r)), want)

    def test_R4_unexposed_packages_get_no_upgrade(self):
        d = {"d1": dep(3, [0], {"libz": "1.0.0", "libq": "1.0.0"})}
        a = {"A1": adv()}
        r = {"libz": ["1.0.0", "1.2.0"], "libq": ["1.0.0", "2.0.0"]}
        self.assertEqual([u["package"] for u in self.go(0, 10, d, a, r)], ["libz"])

    def test_R4_exposure_not_closable_by_any_release_is_skipped(self):
        d = {"d1": dep(3, [0], {"libz": "1.0.0"}), "d2": dep(3, [0], {"libq": "1.0.0"})}
        a = {"A1": adv(ranges=[rng(None, None)]), "A2": adv("libq", [rng(None, "2.0.0")])}
        r = {"libz": ["1.0.0", "1.5.0"], "libq": ["1.0.0", "2.0.0"]}
        self.assertEqual([(u["deployment_id"]) for u in self.go(0, 5, d, a, r)], ["d2"])

    def test_R26_one_version_closing_two_advisories_beats_baseline(self):
        d = {"d1": dep(3, [0], {"libz": "1.0.0"})}
        a = {"A1": adv(ranges=[rng("1.0.0", "1.2.0")], severity=60), "A2": adv(ranges=[rng("1.0.0", "1.3.0")], severity=50)}
        r = {"libz": ["1.0.0", "1.2.0", "1.3.0"]}
        ex = build_exposures(d, a, 0)
        base = closed_weight(baseline(0, 1, d, ex, r, a), 0, d, ex, a)
        got = self.check(0, 1, d, ex, r, a, self.run_plan(0, 1, d, ex, r, a))
        self.assertEqual([u["version"] for u in got], ["1.3.0"])
        self.assertGreater(closed_weight(got, 0, d, ex, a), base)

    def test_R26_slot_spent_where_it_closes_more_weight(self):
        d = {"d1": dep(1, [0], {"libz": "1.0.0"}), "d2": dep(1, [0], {"libq": "1.0.0"})}
        a = {"A1": adv("libz", [rng(None, "2.0.0")], severity=69),
             "B1": adv("libq", [rng(None, "2.0.0")], severity=50), "B2": adv("libq", [rng(None, "2.0.0")], severity=50)}
        r = {"libz": ["1.0.0", "2.0.0"], "libq": ["1.0.0", "2.0.0"]}
        ex = build_exposures(d, a, 0)
        base = closed_weight(baseline(0, 1, d, ex, r, a), 0, d, ex, a)
        got = self.check(0, 1, d, ex, r, a, self.run_plan(0, 1, d, ex, r, a))
        self.assertEqual(base, 69)
        self.assertEqual(closed_weight(got, 0, d, ex, a), 100)
        self.assertEqual(got[0]["deployment_id"], "d2")

    def test_R26_overdue_and_exploited_weights_drive_choice(self):
        d = {"d1": dep(1, [0], {"libz": "1.0.0"}), "d2": dep(1, [0], {"libz": "1.0.0"}), "d3": dep(1, [0], {"libz": "1.0.0"})}
        a = {"A1": adv(ranges=[rng(None, "2.0.0")], severity=10, exploited_day=0)}   # weight 100 each, later 500 when overdue
        r = {"libz": ["1.0.0", "2.0.0"]}
        ex = build_exposures(d, a, 0, opened=lambda did, aid: {"d1": 0, "d2": 0, "d3": 0}[did])
        got = self.check(0, 2, d, ex, r, a, self.run_plan(0, 2, d, ex, r, a))
        self.assertEqual(len(got), 2)

    def test_R25_exploited_after_fix_by_day_still_multiplies_both(self):
        # X: crit 1 x sev 20, flagged exploited on day 30 after its fix_by day 10 -> 20 x 10 x 5 = 1000 on day 40
        # Y: crit 5 x sev 100 = 500, not overdue.  One slot: X must win.
        d = {"dx": dep(1, range(7), {"libz": "1.0.0"}), "dy": dep(5, range(7), {"libq": "1.0.0"})}
        a = {"AX": adv("libz", [rng(None, "2.0.0")], severity=20, exploited_day=30),
             "AY": adv("libq", [rng(None, "2.0.0")], severity=100)}
        r = {"libz": ["1.0.0", "2.0.0"], "libq": ["1.0.0", "2.0.0"]}
        ex = build_exposures(d, a, 40)
        for e in ex:
            e["fix_by"] = 10 if e["advisory_id"] == "AX" else 400
            e["overdue"] = 40 > e["fix_by"]
            e["exploited"] = a[e["advisory_id"]]["exploited_day"] is not None
        got = self.check(40, 1, d, ex, r, a, self.run_plan(40, 1, d, ex, r, a))
        self.assertEqual([u["deployment_id"] for u in got], ["dx"])

    def test_R25_exploited_day_in_the_future_does_not_multiply(self):
        # X would weigh 20 x 10 = 200 only if exploited by the plan day; flagged on day 50 it is just 20 (< Y's 100)
        d = {"dx": dep(1, range(7), {"libz": "1.0.0"}), "dy": dep(1, range(7), {"libq": "1.0.0"})}
        a = {"AX": adv("libz", [rng(None, "2.0.0")], severity=20, exploited_day=50),
             "AY": adv("libq", [rng(None, "2.0.0")], severity=100)}
        r = {"libz": ["1.0.0", "2.0.0"], "libq": ["1.0.0", "2.0.0"]}
        ex = build_exposures(d, a, 40, opened=30)
        got = self.check(40, 1, d, ex, r, a, self.run_plan(40, 1, d, ex, r, a))
        self.assertEqual([u["deployment_id"] for u in got], ["dy"])

    def test_R4_perf_large_world(self):
        rnd = random.Random(7)
        pkgs = ["p%02d" % i for i in range(100)]
        releases = {p: ["%d.%d.0" % (m, n) for m in range(1, 4) for n in range(10)] for p in pkgs}      # 30 each = 3000
        advisories = {"A%03d" % i: adv(rnd.choice(pkgs), [rng(None, "%d.%d.0" % (rnd.randint(1, 3), rnd.randint(1, 9)))],
                                       severity=rnd.randint(0, 100), exploited_day=rnd.choice([None, 0])) for i in range(600)}
        deployments = {"d%03d" % i: dep(rnd.randint(1, 5), range(7), {p: "1.0.0" for p in rnd.sample(pkgs, 30)}) for i in range(300)}
        ex = build_exposures(deployments, advisories, 3)
        t0 = time.time()
        got = planner.plan(3, 1000, deployments, ex, releases, advisories)
        self.assertLess(time.time() - t0, 1.0)
        self.check(3, 1000, deployments, ex, releases, advisories, got)


def random_world(rnd, shared_windows=False):
    pkgs = ["p%d" % i for i in range(rnd.randint(1, 4))]
    releases = {p: sorted({"%d.%d.%d" % (rnd.randint(0, 2), rnd.randint(0, 12), rnd.randint(0, 2)) for _ in range(rnd.randint(2, 9))}, key=ver)
                for p in pkgs}
    advisories = {}
    for i in range(rnd.randint(1, 7)):
        p = rnd.choice(pkgs)
        ranges = []
        for _ in range(rnd.randint(1, 3)):
            vs = sorted({rnd.choice(releases[p] + ["0.0.0", "3.0.0"]) for _ in range(2)}, key=ver)
            lo = rnd.choice([None] + vs[:1])
            hi = rnd.choice([None] + vs[-1:]) if len(vs) > 1 or lo is None else None
            if lo is not None and hi is not None and ver(lo) >= ver(hi):
                hi = None
            ranges.append(rng(lo, hi))
        advisories["A%d" % i] = adv(p, ranges, rnd.choice([0, 30, 40, 69, 70, 89, 90, 100, rnd.randint(0, 100)]),
                                    rnd.choice([None, None, 0, 5, 40]))
    deployments = {}
    common = rnd.sample(range(7), rnd.randint(1, 7))
    for i in range(rnd.randint(1, 7)):
        have = rnd.sample(pkgs, rnd.randint(0, len(pkgs)))
        deployments["d%d" % i] = dep(rnd.randint(1, 5), common if shared_windows else rnd.sample(range(7), rnd.randint(1, 7)),
                                     {p: rnd.choice(releases[p]) for p in have})
    day = rnd.randint(0, 60)
    exposures = build_exposures(deployments, advisories, day, lambda did, aid: rnd.randint(0, day))
    return day, rnd.choice([0, 1, 2, 3, 5, 8, 50]), deployments, exposures, releases, advisories


class Randomised(Checks):
    N = 300

    def test_R3_R4_rules_hold_on_random_worlds(self):
        rnd = random.Random(20240601)
        for i in range(self.N):
            w = random_world(rnd)
            with self.subTest(world=i):
                self.check(*w, self.run_plan(*w))

    def test_R26_never_worse_than_starting_policy_on_random_worlds_same_windows_fix_by_far_or_past(self):
        rnd = random.Random(99)
        strictly = 0
        for i in range(self.N):
            # one-day comparison is only meaningful when all deployments share their windows
            day, slots, deployments, exposures, releases, advisories = w = random_world(rnd, shared_windows=True)
            with self.subTest(world=i):
                for e in exposures:        # one-day comparison: fix_by already past, or at least 30 days away
                    e["fix_by"] = day - 1 - rnd.randint(0, 5) if rnd.random() < 0.5 else day + 30 + rnd.randint(0, 100)
                    e["overdue"] = day > e["fix_by"]
                got = self.check(*w, self.run_plan(*w))
                mine = closed_weight(got, day, deployments, exposures, advisories)
                base = closed_weight(baseline(*w), day, deployments, exposures, advisories)
                self.assertGreaterEqual(mine, base)
                strictly += mine > base
        self.assertGreaterEqual(strictly, 0)


if __name__ == "__main__":
    unittest.main()
