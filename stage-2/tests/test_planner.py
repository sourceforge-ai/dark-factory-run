"""Stage-2 unit tests for app.planner.plan (spec sections 1, 10, 14 as changed by "Plans" and
"A starting policy" in stage-2; Yanked releases; Freezes).

THE CONTRACT UNDER TEST (the test-writer defines it; the planner builder implements it)

  plan(day, slots, deployments, exposures, releases, advisories, yanked=frozenset(), frozen=frozenset())
      -> [{"deployment_id", "ecosystem", "package", "version"}]

A package is identified by the pair KEY = (ecosystem, name), ecosystem in plain|wren|heron|crane.

  deployments {id: {criticality, windows, packages: {KEY: version_text}}}
  exposures   [{deployment_id, advisory_id, ecosystem, package, version, opened_day, fix_by,
                exploited, overdue}]                                  (the open ones)
  releases    {KEY: [version_text, ...]}                              (as released, any order)
  advisories  {id: {ecosystem, package, ranges, severity, exploited_day}}
  yanked      set of (ecosystem, package, version_text) where version_text is a release text exactly
              as it appears in `releases`: the planner must never name a yanked release
  frozen      set of deployment ids that are frozen on `day`: they get no upgrade

Every version is compared in its ecosystem's order (stage-2 spec "Versions"): `newer`, "inside a
range" and "oldest" all use it. The upgrade's "version" is the release text as released.
The function is pure: it must not change its arguments.

SLOTS (spec "Plans"): the upgrades of one wren, heron or crane package to the same version take one
slot together, whatever the number of deployments; each plain upgrade takes a slot of its own.
Rule 3: the plan takes at most `slots` slots, at most one upgrade per deployment and package, and
every upgrade closes an open exposure. Rule 4: the plan takes fewer than `slots` slots only when no
further upgrade allowed by 3 would close an open exposure.

To keep these tests independent of app.versions, this file carries its own tiny ordering for the
restricted version shapes it uses: plain dotted numbers; wren X.Y.Z[-pre.ids]; heron
[E!]N.N[.N..][(.dev|a|b|rc|.post)N]; crane [E:]upstream[-rev] with `~`.
"""
import copy
import random
import re
import time
import unittest
from functools import cmp_to_key

from app import planner

ECOS = ("plain", "wren", "heron", "crane")


# ----------------------------------------------------------------------- version order (test-local)
def _nums(s):
    return tuple(int(x) for x in s.split("."))


def _crane_char(c):
    if c is None:
        return 0
    if c == "~":
        return -1
    if c == ".":
        return 200
    if c == "+":
        return 201
    return ord(c)


def _crane_part(a, b):
    ra, rb = re.findall(r"(\D*)(\d*)", a), re.findall(r"(\D*)(\d*)", b)
    n = max(len(ra), len(rb))
    ra += [("", "")] * (n - len(ra))
    rb += [("", "")] * (n - len(rb))
    for (sa, da), (sb, db) in zip(ra, rb):
        for i in range(max(len(sa), len(sb))):
            ca = _crane_char(sa[i] if i < len(sa) else None)
            cb = _crane_char(sb[i] if i < len(sb) else None)
            if ca != cb:
                return -1 if ca < cb else 1
        na, nb = int(da or 0), int(db or 0)
        if na != nb:
            return -1 if na < nb else 1
    return 0


def _crane_split(v):
    epoch, _, rest = v.rpartition(":") if ":" in v else ("0", "", v)
    up, dash, rev = rest.rpartition("-") if "-" in rest else (rest, "", "0")
    return int(epoch or 0), up, rev or "0"


def vkey(eco, v):
    if eco == "plain":
        return _nums(v)
    if eco == "wren":
        core, _, pre = v.partition("-")
        if not pre:
            return (_nums(core), 1, ())
        return (_nums(core), 0, tuple((0, int(i), "") if i.isdigit() else (1, 0, i) for i in pre.split(".")))
    if eco == "heron":
        m = re.fullmatch(r"(?:(\d+)!)?(\d+(?:\.\d+)*)(?:\.?(dev|a|b|rc|post)(\d+))?", v)
        nums = list(_nums(m.group(2)))
        nums += [0] * (5 - len(nums))
        rank = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}[m.group(3)]
        return (int(m.group(1) or 0), tuple(nums), rank, int(m.group(4) or 0))
    raise ValueError(eco)


def vcmp(eco, a, b):
    if eco == "crane":
        ea, ua, ra = _crane_split(a)
        eb, ub, rb = _crane_split(b)
        if ea != eb:
            return -1 if ea < eb else 1
        return _crane_part(ua, ub) or _crane_part(ra, rb)
    ka, kb = vkey(eco, a), vkey(eco, b)
    return (ka > kb) - (ka < kb)


def vsort(eco, vs):
    return sorted(vs, key=cmp_to_key(lambda a, b: vcmp(eco, a, b)))


# ----------------------------------------------------------------------- model helpers
def K(p):
    return p if isinstance(p, tuple) else ("plain", p)


def nr(releases):
    return {K(k): list(v) for k, v in releases.items()}


def inside(eco, v, ranges):
    return any((r["introduced"] is None or vcmp(eco, v, r["introduced"]) >= 0) and
               (r["fixed"] is None or vcmp(eco, v, r["fixed"]) < 0) for r in ranges)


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


def akey(a):
    return (a["ecosystem"], a["package"])


def build_exposures(deployments, advisories, day, opened=0):
    out = []
    for did, d in sorted(deployments.items()):
        for aid, a in sorted(advisories.items()):
            k = akey(a)
            cur = d["packages"].get(k)
            if cur is not None and inside(k[0], cur, a["ranges"]):
                o = opened(did, aid) if callable(opened) else opened
                fb = fix_by_of(o, a["severity"])
                out.append({"deployment_id": did, "advisory_id": aid, "ecosystem": k[0], "package": k[1],
                            "version": cur, "opened_day": o, "fix_by": fb,
                            "exploited": a["exploited_day"] is not None, "overdue": day > fb})
    return out


def usable(k, cur, releases, yanked):
    """Released, not yanked, newer than cur in the ecosystem's order."""
    return [v for v in releases.get(k, []) if vcmp(k[0], v, cur) > 0 and (k[0], k[1], v) not in yanked]


def closable_pairs(day, deployments, exposures, releases, advisories, yanked=frozenset(), frozen=frozenset()):
    pairs = set()
    for e in exposures:
        d = deployments[e["deployment_id"]]
        if day % 7 not in d["windows"] or e["deployment_id"] in frozen:
            continue
        a = advisories[e["advisory_id"]]
        k = akey(a)
        cur = d["packages"][k]
        if any(not inside(k[0], v, a["ranges"]) for v in usable(k, cur, releases, yanked)):
            pairs.add((e["deployment_id"], k))
    return pairs


def canon(k, v, releases):
    return next(r for r in releases[k] if vcmp(k[0], r, v) == 0)


def slots_used(upgrades, releases):
    used = set()
    for i, u in enumerate(upgrades):
        k = (u["ecosystem"], u["package"])
        used.add(("plain", i) if k[0] == "plain" else (k, canon(k, u["version"], releases)))
    return len(used)


def closed_weight(upgrades, day, deployments, exposures, advisories):
    chosen = {(u["deployment_id"], (u["ecosystem"], u["package"])): u["version"] for u in upgrades}
    total = 0
    for e in exposures:
        k = (e["ecosystem"], e["package"])
        v = chosen.get((e["deployment_id"], k))
        if v is not None and not inside(k[0], v, advisories[e["advisory_id"]]["ranges"]):
            total += weight(e, deployments, advisories, day)
    return total


def baseline(day, slots, deployments, exposures, releases, advisories, yanked=frozenset(), frozen=frozenset()):
    """Stage-2 "A starting policy": section 14 with ecosystems, slots, freezes and yanks."""
    releases = nr(releases)
    cands = []
    for e in exposures:
        d = deployments[e["deployment_id"]]
        if day % 7 in d["windows"] and e["deployment_id"] not in frozen:
            cands.append(e)
    cands.sort(key=lambda e: (-weight(e, deployments, advisories, day), e["deployment_id"], e["advisory_id"]))
    plan, used_pairs, used_slots = [], set(), set()
    for e in cands:
        a = advisories[e["advisory_id"]]
        k = akey(a)
        pair = (e["deployment_id"], k)
        if pair in used_pairs:
            continue
        cur = deployments[e["deployment_id"]]["packages"][k]
        for v in vsort(k[0], [v for v in usable(k, cur, releases, yanked) if not inside(k[0], v, a["ranges"])]):
            slot = ("plain", len(plan)) if k[0] == "plain" else (k, canon(k, v, releases))
            if slot in used_slots or len(used_slots) < slots:
                used_slots.add(slot)
                plan.append({"deployment_id": e["deployment_id"], "ecosystem": k[0], "package": k[1], "version": v})
                used_pairs.add(pair)
                break
    return plan


def rng(i, f):
    return {"introduced": i, "fixed": f}


def dep(crit=3, windows=(0,), packages=None):
    return {"criticality": crit, "windows": list(windows), "packages": {K(k): v for k, v in (packages or {}).items()}}


def adv(pkg="libz", ranges=None, severity=75, exploited_day=None):
    eco, name = K(pkg)
    return {"ecosystem": eco, "package": name,
            "ranges": ranges if ranges is not None else [rng("1.0.0", "1.2.0")],
            "severity": severity, "exploited_day": exploited_day}


def world(day, slots, deployments, advisories, releases, yanked=(), frozen=(), opened=0):
    ex = build_exposures(deployments, advisories, day, opened)
    return (day, slots, deployments, ex, nr(releases), advisories, frozenset(yanked), frozenset(frozen))


class Checks(unittest.TestCase):
    def check(self, w, plan):
        """Rules 3 and 4 (slot-counted) plus usefulness: every upgrade closes at least one open exposure."""
        day, slots, deployments, exposures, releases, advisories = w[:6]
        yanked = w[6] if len(w) > 6 else frozenset()
        frozen = w[7] if len(w) > 7 else frozenset()
        releases = nr(releases)
        self.assertIsInstance(plan, list)
        seen = set()
        for u in plan:
            self.assertEqual(set(u), {"deployment_id", "ecosystem", "package", "version"})
            d, k, v = u["deployment_id"], (u["ecosystem"], u["package"]), u["version"]
            self.assertIn(d, deployments)
            self.assertNotIn(d, frozen, "upgrade of a frozen deployment")
            self.assertNotIn((d, k), seen, "two upgrades for one deployment+package")
            seen.add((d, k))
            self.assertIn(day % 7, deployments[d]["windows"], "outside the deployment's windows")
            self.assertIn(k, deployments[d]["packages"], "package not run")
            self.assertIn(v, releases[k], "version not released (as written)")
            self.assertNotIn((k[0], k[1], v), yanked, "yanked release named")
            self.assertGreater(vcmp(k[0], v, deployments[d]["packages"][k]), 0, "not newer")
            closes = [e for e in exposures if (e["deployment_id"], (e["ecosystem"], e["package"])) == (d, k)
                      and not inside(k[0], v, advisories[e["advisory_id"]]["ranges"])]
            self.assertTrue(closes, "upgrade %s closes nothing" % (u,))
        used = slots_used(plan, releases)
        self.assertLessEqual(used, slots, "plan takes more slots than allowed")
        if used < slots:
            left = closable_pairs(day, deployments, exposures, releases, advisories, yanked, frozen) - seen
            self.assertEqual(left, set(), "slots left unused while closing upgrades exist")
        return plan

    def run_plan(self, w):
        args = copy.deepcopy(w)
        day, slots, deployments, exposures, releases, advisories = args[:6]
        yanked = args[6] if len(args) > 6 else frozenset()
        frozen = args[7] if len(args) > 7 else frozenset()
        got = planner.plan(day, slots, deployments, exposures, releases, advisories, yanked=yanked, frozen=frozen)
        self.assertEqual(args, copy.deepcopy(w), "planner mutated its input")
        return got

    def go(self, w):
        return self.check(w, self.run_plan(w))


def ups(plan):
    return sorted((u["deployment_id"], u["ecosystem"], u["package"], u["version"]) for u in plan)


class Hand(Checks):
    def base_world(self):
        deployments = {"d1": dep(3, [0, 3], {"libz": "1.0.0"}), "d2": dep(2, [1], {"libz": "1.0.0"}),
                       "d3": dep(4, range(7), {"libz": "1.0.0"})}
        advisories = {"A1": adv()}
        releases = {"libz": ["1.0.0", "1.1.0", "1.2.0", "1.3.0"]}
        return deployments, advisories, releases

    # ---- stage-1 behaviour, kept for plain packages (R3, R4, R24, R26)
    def test_R3_slots_zero_is_empty(self):
        d, a, r = self.base_world()
        self.assertEqual(self.go(world(0, 0, d, a, r)), [])

    def test_R3_shape_and_closing_version(self):
        d, a, r = self.base_world()
        plan = self.go(world(0, 1, d, a, r))
        self.assertEqual(len(plan), 1)
        self.assertEqual(plan[0]["ecosystem"], "plain")
        self.assertIn(plan[0]["version"], ("1.2.0", "1.3.0"))

    def test_R3_windows_use_day_mod_7(self):
        d, a, r = self.base_world()
        for day, want in ((7, {"d1", "d3"}), (8, {"d2", "d3"}), (13, {"d3"}), (10, {"d1", "d3"}), (15, {"d2", "d3"})):
            with self.subTest(day=day):
                plan = self.go(world(day, 10, d, a, r))
                self.assertEqual({u["deployment_id"] for u in plan}, want)

    def test_R3_no_window_no_plan(self):
        d = {"d1": dep(3, [5], {"libz": "1.0.0"})}
        _, a, r = self.base_world()
        self.assertEqual(self.go(world(0, 5, d, a, r)), [])

    def test_R3_nothing_newer_released(self):
        d = {"d1": dep(3, [0], {"libz": "1.2.0"})}
        a = {"A1": adv(ranges=[rng(None, None)])}
        r = {"libz": ["1.0.0", "1.1.0", "1.2.0"]}
        self.assertEqual(self.go(world(0, 5, d, a, r)), [])

    def test_R3_only_released_versions(self):
        d = {"d1": dep(3, [0], {"libz": "1.0.0"})}
        a = {"A1": adv(ranges=[rng(None, "1.4.0")])}
        r = {"libz": ["1.0.0", "1.1.0", "1.5.0"]}
        self.assertEqual([u["version"] for u in self.go(world(0, 5, d, a, r))], ["1.5.0"])

    def test_R3_upgrade_must_leave_every_range(self):
        d = {"d1": dep(3, [0], {"libz": "1.0.0"})}
        a = {"A1": adv(ranges=[rng("1.0.0", "1.2.0"), rng("1.3.0", "1.5.0")])}
        r = {"libz": ["1.0.0", "1.1.0", "1.3.0", "1.4.0", "1.6.0"]}
        self.assertEqual([u["version"] for u in self.go(world(0, 1, d, a, r))], ["1.6.0"])

    def test_R3_numeric_version_order(self):
        d = {"d1": dep(3, [0], {"libz": "1.9.0"})}
        a = {"A1": adv(ranges=[rng(None, "1.10.0")])}
        r = {"libz": ["1.9.0", "1.10.0", "1.2.0"]}
        self.assertEqual([u["version"] for u in self.go(world(0, 1, d, a, r))], ["1.10.0"])

    def test_R3_one_upgrade_per_deployment_and_package(self):
        d = {"d1": dep(3, [0], {"libz": "1.0.0"})}
        a = {"A1": adv(ranges=[rng("1.0.0", "1.1.0")]), "A2": adv(ranges=[rng("1.0.0", "1.2.0")]), "A3": adv(ranges=[rng(None, "1.3.0")])}
        r = {"libz": ["1.0.0", "1.1.0", "1.2.0", "1.3.0"]}
        self.assertEqual(len(self.go(world(0, 10, d, a, r))), 1)

    def test_R4_slots_limit_and_all_closable_used(self):
        pk = ["pa", "pb", "pc", "pd", "pe"]
        d = {"d1": dep(3, [0], {p: "1.0.0" for p in pk}), "d2": dep(2, [0], {p: "1.0.0" for p in pk[:2]})}
        a = {"V" + p: adv(p, [rng(None, "2.0.0")]) for p in pk}
        r = {p: ["1.0.0", "2.0.0"] for p in pk}
        for slots, want in ((1, 1), (3, 3), (7, 7), (8, 7), (1000, 7)):
            with self.subTest(slots=slots):
                self.assertEqual(len(self.go(world(0, slots, d, a, r))), want)

    def test_R4_unexposed_packages_get_no_upgrade(self):
        d = {"d1": dep(3, [0], {"libz": "1.0.0", "libq": "1.0.0"})}
        a = {"A1": adv()}
        r = {"libz": ["1.0.0", "1.2.0"], "libq": ["1.0.0", "2.0.0"]}
        self.assertEqual([u["package"] for u in self.go(world(0, 10, d, a, r))], ["libz"])

    def test_R4_exposure_not_closable_by_any_release_is_skipped(self):
        d = {"d1": dep(3, [0], {"libz": "1.0.0"}), "d2": dep(3, [0], {"libq": "1.0.0"})}
        a = {"A1": adv(ranges=[rng(None, None)]), "A2": adv("libq", [rng(None, "2.0.0")])}
        r = {"libz": ["1.0.0", "1.5.0"], "libq": ["1.0.0", "2.0.0"]}
        self.assertEqual([u["deployment_id"] for u in self.go(world(0, 5, d, a, r))], ["d2"])

    def test_R26_one_version_closing_two_advisories_beats_baseline(self):
        d = {"d1": dep(3, [0], {"libz": "1.0.0"})}
        a = {"A1": adv(ranges=[rng("1.0.0", "1.2.0")], severity=60), "A2": adv(ranges=[rng("1.0.0", "1.3.0")], severity=50)}
        r = {"libz": ["1.0.0", "1.2.0", "1.3.0"]}
        w = world(0, 1, d, a, r)
        base = closed_weight(baseline(*w), 0, d, w[3], a)
        got = self.go(w)
        self.assertEqual([u["version"] for u in got], ["1.3.0"])
        self.assertGreater(closed_weight(got, 0, d, w[3], a), base)

    def test_R26_slot_spent_where_it_closes_more_weight(self):
        d = {"d1": dep(1, [0], {"libz": "1.0.0"}), "d2": dep(1, [0], {"libq": "1.0.0"})}
        a = {"A1": adv("libz", [rng(None, "2.0.0")], severity=69),
             "B1": adv("libq", [rng(None, "2.0.0")], severity=50), "B2": adv("libq", [rng(None, "2.0.0")], severity=50)}
        r = {"libz": ["1.0.0", "2.0.0"], "libq": ["1.0.0", "2.0.0"]}
        w = world(0, 1, d, a, r)
        base = closed_weight(baseline(*w), 0, d, w[3], a)
        got = self.go(w)
        self.assertEqual(base, 69)
        self.assertEqual(closed_weight(got, 0, d, w[3], a), 100)
        self.assertEqual(got[0]["deployment_id"], "d2")

    def test_R25_exploited_after_fix_by_day_still_multiplies_both(self):
        d = {"dx": dep(1, range(7), {"libz": "1.0.0"}), "dy": dep(5, range(7), {"libq": "1.0.0"})}
        a = {"AX": adv("libz", [rng(None, "2.0.0")], severity=20, exploited_day=30),
             "AY": adv("libq", [rng(None, "2.0.0")], severity=100)}
        r = {"libz": ["1.0.0", "2.0.0"], "libq": ["1.0.0", "2.0.0"]}
        w = world(40, 1, d, a, r)
        for e in w[3]:
            e["fix_by"] = 10 if e["advisory_id"] == "AX" else 400
            e["overdue"] = 40 > e["fix_by"]
            e["exploited"] = a[e["advisory_id"]]["exploited_day"] is not None
        self.assertEqual([u["deployment_id"] for u in self.go(w)], ["dx"])

    def test_R25_exploited_day_in_the_future_does_not_multiply(self):
        d = {"dx": dep(1, range(7), {"libz": "1.0.0"}), "dy": dep(1, range(7), {"libq": "1.0.0"})}
        a = {"AX": adv("libz", [rng(None, "2.0.0")], severity=20, exploited_day=50),
             "AY": adv("libq", [rng(None, "2.0.0")], severity=100)}
        r = {"libz": ["1.0.0", "2.0.0"], "libq": ["1.0.0", "2.0.0"]}
        self.assertEqual([u["deployment_id"] for u in self.go(world(40, 1, d, a, r, opened=30))], ["dy"])

    # ---- S-slots: sharing
    def heron_world(self, extra_deployments=None):
        d = {"d1": dep(3, range(7), {("heron", "libz"): "1.0"}), "d2": dep(2, range(7), {("heron", "libz"): "1.0"}),
             "d3": dep(4, range(7), {("heron", "libz"): "1.0"})}
        d.update(extra_deployments or {})
        a = {"A1": adv(("heron", "libz"), [rng(None, "2.0")])}
        r = {("heron", "libz"): ["1.0", "2.0", "2.1"]}
        return d, a, r

    def test_S_shared_slot_one_slot_many_deployments(self):
        d, a, r = self.heron_world()
        got = self.go(world(0, 1, d, a, r))
        self.assertEqual({u["deployment_id"] for u in got}, {"d1", "d2", "d3"})
        self.assertEqual({u["version"] for u in got}, {"2.0"})
        self.assertTrue(all((u["ecosystem"], u["package"]) == ("heron", "libz") for u in got))

    def test_S_shared_slot_holds_for_wren_and_crane_too(self):
        for eco, vers in (("wren", ["1.0.0", "2.0.0"]), ("crane", ["1.0", "2.0"])):
            with self.subTest(eco=eco):
                k = (eco, "libz")
                d = {i: dep(3, range(7), {k: vers[0]}) for i in ("d1", "d2", "d3", "d4")}
                a = {"A1": adv(k, [rng(None, vers[1])])}
                got = self.go(world(0, 1, d, a, {k: vers}))
                self.assertEqual({u["deployment_id"] for u in got}, {"d1", "d2", "d3", "d4"})

    def test_S_plain_takes_a_slot_per_upgrade(self):
        d = {i: dep(3, range(7), {"libz": "1.0.0"}) for i in ("d1", "d2", "d3")}
        a = {"A1": adv(ranges=[rng(None, "2.0.0")])}
        r = {"libz": ["1.0.0", "2.0.0"]}
        for slots, want in ((1, 1), (2, 2), (3, 3), (9, 3)):
            with self.subTest(slots=slots):
                self.assertEqual(len(self.go(world(0, slots, d, a, r))), want)

    def test_S_different_ecosystems_are_different_slots_even_with_one_name_and_version(self):
        d = {"d1": dep(3, range(7), {("heron", "libz"): "1.0"}), "d2": dep(3, range(7), {("crane", "libz"): "1.0"})}
        a = {"A1": adv(("heron", "libz"), [rng(None, "2.0")]), "A2": adv(("crane", "libz"), [rng(None, "2.0")])}
        r = {("heron", "libz"): ["1.0", "2.0"], ("crane", "libz"): ["1.0", "2.0"]}
        self.assertEqual(len(self.go(world(0, 1, d, a, r))), 1)
        got = self.go(world(0, 2, d, a, r))
        self.assertEqual({(u["deployment_id"], u["ecosystem"]) for u in got}, {("d1", "heron"), ("d2", "crane")})

    def test_S_advisory_of_one_ecosystem_does_not_touch_the_same_name_in_another(self):
        d = {"d1": dep(3, range(7), {("heron", "libz"): "1.0", ("crane", "libz"): "1.0"})}
        a = {"A1": adv(("heron", "libz"), [rng(None, "2.0")])}
        r = {("heron", "libz"): ["1.0", "2.0"], ("crane", "libz"): ["1.0", "2.0"]}
        got = self.go(world(0, 5, d, a, r))
        self.assertEqual(ups(got), [("d1", "heron", "libz", "2.0")])

    def test_S_upgrade_names_the_release_as_released(self):
        d = {"d1": dep(3, range(7), {("heron", "libz"): "1.0"})}
        a = {"A1": adv(("heron", "libz"), [rng(None, "2.0")])}
        r = {("heron", "libz"): ["1.0", "2.0.0"]}      # "2.0.0" is the same version as "2.0"; named as released
        got = self.go(world(0, 1, d, a, r))
        self.assertEqual(ups(got), [("d1", "heron", "libz", "2.0.0")])

    def test_S_slot_sharing_decides_which_packages_fit_the_slots(self):
        # heron libz on d1,d2 (crit 3 each) share one slot; crane libz d3 takes one; plain libz d4 (crit 5) takes one.
        # Two slots: heron(3+3) + plain(5) = 11 beats crane+plain = 8 and heron+crane = 9.
        d = {"d1": dep(3, range(7), {("heron", "libz"): "1.0"}), "d2": dep(3, range(7), {("heron", "libz"): "1.0"}),
             "d3": dep(3, range(7), {("crane", "libz"): "1.0"}), "d4": dep(5, range(7), {"libz": "1.0"})}
        a = {"A1": adv(("heron", "libz"), [rng(None, "2.0")], 50), "A2": adv(("crane", "libz"), [rng(None, "2.0")], 50),
             "A3": adv("libz", [rng(None, "2.0")], 50)}
        r = {("heron", "libz"): ["1.0", "2.0"], ("crane", "libz"): ["1.0", "2.0"], "libz": ["1.0", "2.0"]}
        got = self.go(world(0, 2, d, a, r))
        self.assertEqual({u["deployment_id"] for u in got}, {"d1", "d2", "d4"})

    def test_S_exposure_needing_a_new_slot_is_passed_over_and_the_walk_goes_on(self):
        d = {"d1": dep(5, range(7), {"libz": "1.0"}),
             "d2": dep(4, range(7), {("heron", "libz"): "1.0"}),
             "d3": dep(3, range(7), {("heron", "libq"): "1.0"}),
             "d4": dep(2, range(7), {("heron", "libz"): "1.0"})}
        a = {"A1": adv("libz", [rng(None, "2.0")], 80), "A2": adv(("heron", "libz"), [rng(None, "2.0")], 80),
             "A3": adv(("heron", "libq"), [rng(None, "3.0")], 80)}
        r = {"libz": ["1.0", "2.0"], ("heron", "libz"): ["1.0", "2.0"], ("heron", "libq"): ["1.0", "3.0"]}
        w = world(0, 2, d, a, r)
        got = self.go(w)
        self.assertEqual({u["deployment_id"] for u in got}, {"d1", "d2", "d4"})

    def test_S_one_version_closing_both_advisories_shares_a_slot(self):
        # d1 (inside A1 only) is closed by 2.0 or 2.1; d2 (inside A2 only) only by 2.1. One slot: 2.1 for both
        # closes more weight than the starting policy (which names 2.0 for d1 and then has no slot for d2).
        d = {"d1": dep(3, range(7), {("heron", "libz"): "1.0"}), "d2": dep(3, range(7), {("heron", "libz"): "2.0"})}
        a = {"A1": adv(("heron", "libz"), [rng(None, "2.0")], 50), "A2": adv(("heron", "libz"), [rng("2.0", "2.1")], 50)}
        r = {("heron", "libz"): ["1.0", "2.0", "2.1"]}
        w = world(0, 1, d, a, r)
        got = self.go(w)
        self.assertGreaterEqual(closed_weight(got, 0, d, w[3], a), closed_weight(baseline(*w), 0, d, w[3], a))
        self.assertEqual(len(self.go(world(0, 2, d, a, r))), 2)

    # ---- S-order: versions in the ecosystem's order
    def test_S_wren_prerelease_is_older_than_its_release(self):
        k = ("wren", "libz")
        d = {"d1": dep(3, range(7), {k: "1.0.0"})}
        a = {"A1": adv(k, [rng(None, "2.0.0")])}
        r = {k: ["1.0.0", "2.0.0-rc.1", "2.0.0"]}
        self.assertEqual([u["version"] for u in self.go(world(0, 1, d, a, r))], ["2.0.0"])

    def test_S_heron_release_candidate_is_older_than_its_release(self):
        k = ("heron", "libz")
        d = {"d1": dep(3, range(7), {k: "1.0"})}
        a = {"A1": adv(k, [rng(None, "2.0")])}
        r = {k: ["1.0", "2.0rc1", "2.0.dev3", "2.0"]}
        self.assertEqual([u["version"] for u in self.go(world(0, 1, d, a, r))], ["2.0"])

    def test_S_heron_epoch_beats_the_release_part(self):
        k = ("heron", "libz")
        d = {"d1": dep(3, range(7), {k: "3.0"})}
        a = {"A1": adv(k, [rng(None, "1!0.5")])}
        r = {k: ["3.0", "9.0", "1!1.0"]}              # 9.0 is newer than 3.0 but still older than any epoch-1 version
        self.assertEqual([u["version"] for u in self.go(world(0, 1, d, a, r))], ["1!1.0"])

    def test_S_crane_tilde_is_older_than_the_end(self):
        k = ("crane", "libz")
        d = {"d1": dep(3, range(7), {k: "1.0"})}
        a = {"A1": adv(k, [rng(None, "1.5")])}
        r = {k: ["1.0", "1.5~rc1", "1.5"]}
        self.assertEqual([u["version"] for u in self.go(world(0, 1, d, a, r))], ["1.5"])

    def test_S_crane_revision_orders_after_upstream(self):
        k = ("crane", "libz")
        d = {"d1": dep(3, range(7), {k: "1.0-1"})}
        a = {"A1": adv(k, [rng(None, "1.0-3")])}
        r = {k: ["1.0-1", "1.0-2", "1.0-3", "0.9-9"]}
        self.assertEqual([u["version"] for u in self.go(world(0, 1, d, a, r))], ["1.0-3"])

    def test_S_numeric_order_per_ecosystem_not_text_order(self):
        for eco, cur, fixed, vers in (("wren", "1.9.0", "1.10.0", ["1.9.0", "1.10.0", "1.2.0"]),
                                      ("heron", "1.9", "1.10", ["1.9", "1.10", "1.2"]),
                                      ("crane", "1.9", "1.10", ["1.9", "1.10", "1.2"])):
            with self.subTest(eco=eco):
                k = (eco, "libz")
                d = {"d1": dep(3, range(7), {k: cur})}
                a = {"A1": adv(k, [rng(None, fixed)])}
                self.assertEqual([u["version"] for u in self.go(world(0, 1, d, a, {k: vers}))], [fixed])

    # ---- yanks
    def test_Y_yanked_release_is_never_named_next_oldest_closer_is_used(self):
        d, a, r = self.heron_world()
        w = world(0, 5, d, a, r, yanked={("heron", "libz", "2.0")})
        got = self.go(w)
        self.assertEqual({u["version"] for u in got}, {"2.1"})
        self.assertEqual({u["deployment_id"] for u in got}, {"d1", "d2", "d3"})

    def test_Y_all_closers_yanked_means_no_upgrade(self):
        d, a, r = self.heron_world()
        w = world(0, 5, d, a, r, yanked={("heron", "libz", "2.0"), ("heron", "libz", "2.1")})
        self.assertEqual(self.go(w), [])

    def test_Y_yank_only_hits_its_own_ecosystem(self):
        d = {"d1": dep(3, range(7), {("heron", "libz"): "1.0"}), "d2": dep(3, range(7), {("crane", "libz"): "1.0"})}
        a = {"A1": adv(("heron", "libz"), [rng(None, "2.0")]), "A2": adv(("crane", "libz"), [rng(None, "2.0")])}
        r = {("heron", "libz"): ["1.0", "2.0"], ("crane", "libz"): ["1.0", "2.0"]}
        got = self.go(world(0, 5, d, a, r, yanked={("heron", "libz", "2.0")}))
        self.assertEqual(ups(got), [("d2", "crane", "libz", "2.0")])

    def test_Y_plain_yank(self):
        d = {"d1": dep(3, range(7), {"libz": "1.0.0"})}
        a = {"A1": adv(ranges=[rng(None, "2.0.0")])}
        r = {"libz": ["1.0.0", "2.0.0", "2.1.0"]}
        got = self.go(world(0, 1, d, a, r, yanked={("plain", "libz", "2.0.0")}))
        self.assertEqual([u["version"] for u in got], ["2.1.0"])

    def test_Y_yanked_versions_do_not_make_an_exposure_closable_for_rule_4(self):
        d = {"d1": dep(3, range(7), {"libz": "1.0.0"}), "d2": dep(3, range(7), {"libq": "1.0.0"})}
        a = {"A1": adv(ranges=[rng(None, "2.0.0")]), "A2": adv("libq", [rng(None, "2.0.0")])}
        r = {"libz": ["1.0.0", "2.0.0"], "libq": ["1.0.0", "2.0.0"]}
        got = self.go(world(0, 5, d, a, r, yanked={("plain", "libz", "2.0.0")}))
        self.assertEqual([u["deployment_id"] for u in got], ["d2"])

    def test_Y_a_yanked_release_still_counts_as_where_a_deployment_runs(self):
        # d1 runs the yanked 2.0 (it is inside the advisory range); the plan may move it past, never onto a yank
        d = {"d1": dep(3, range(7), {"libz": "2.0.0"})}
        a = {"A1": adv(ranges=[rng("2.0.0", "2.2.0")])}
        r = {"libz": ["2.0.0", "2.1.0", "2.2.0"]}
        got = self.go(world(0, 1, d, a, r, yanked={("plain", "libz", "2.0.0"), ("plain", "libz", "2.1.0")}))
        self.assertEqual([u["version"] for u in got], ["2.2.0"])

    # ---- freezes
    def test_F_frozen_deployment_gets_no_upgrade(self):
        d, a, r = self.heron_world()
        got = self.go(world(0, 5, d, a, r, frozen={"d2"}))
        self.assertEqual({u["deployment_id"] for u in got}, {"d1", "d3"})

    def test_F_all_frozen_means_empty(self):
        d, a, r = self.heron_world()
        self.assertEqual(self.go(world(0, 5, d, a, r, frozen={"d1", "d2", "d3"})), [])

    def test_F_frozen_exposure_does_not_hold_a_slot_so_the_slot_goes_elsewhere(self):
        d = {"d1": dep(5, range(7), {"libz": "1.0.0"}), "d2": dep(1, range(7), {"libz": "1.0.0"})}
        a = {"A1": adv(ranges=[rng(None, "2.0.0")])}
        r = {"libz": ["1.0.0", "2.0.0"]}
        got = self.go(world(0, 1, d, a, r, frozen={"d1"}))
        self.assertEqual([u["deployment_id"] for u in got], ["d2"])

    def test_F_freeze_applies_only_to_the_given_deployment_not_its_package_peers(self):
        d = {"d1": dep(3, range(7), {("wren", "libz"): "1.0.0"}), "d2": dep(3, range(7), {("wren", "libz"): "1.0.0"})}
        a = {"A1": adv(("wren", "libz"), [rng(None, "2.0.0")])}
        r = {("wren", "libz"): ["1.0.0", "2.0.0"]}
        got = self.go(world(0, 1, d, a, r, frozen={"d1"}))
        self.assertEqual(ups(got), [("d2", "wren", "libz", "2.0.0")])

    def test_F_frozen_set_may_name_unknown_deployments(self):
        d, a, r = self.heron_world()
        got = self.go(world(0, 5, d, a, r, frozen={"nope", "d1"}))
        self.assertEqual({u["deployment_id"] for u in got}, {"d2", "d3"})

    def test_F_yanks_and_freezes_default_to_none(self):
        d, a, r = self.heron_world()
        w = world(0, 1, d, a, r)
        got = planner.plan(w[0], w[1], copy.deepcopy(w[2]), copy.deepcopy(w[3]), copy.deepcopy(w[4]), copy.deepcopy(w[5]))
        self.check(w, got)
        self.assertEqual(len(got), 3)

    def test_R4_perf_large_world(self):
        rnd = random.Random(7)
        pkgs = [(rnd.choice(ECOS), "p%02d" % i) for i in range(100)]
        releases = {p: ["%d.%d.0" % (m, n) for m in range(1, 4) for n in range(10)] for p in pkgs}
        advisories = {"A%03d" % i: adv(rnd.choice(pkgs), [rng(None, "%d.%d.0" % (rnd.randint(1, 3), rnd.randint(1, 9)))],
                                       severity=rnd.randint(0, 100), exploited_day=rnd.choice([None, 0])) for i in range(600)}
        deployments = {"d%03d" % i: dep(rnd.randint(1, 5), range(7), {p: "1.0.0" for p in rnd.sample(pkgs, 30)}) for i in range(300)}
        yanked = {(p[0], p[1], rnd.choice(releases[p])) for p in pkgs}
        frozen = {"d%03d" % i for i in range(0, 300, 7)}
        w = world(3, 1000, deployments, advisories, releases, yanked, frozen)
        t0 = time.time()
        got = planner.plan(3, 1000, deployments, w[3], releases, advisories, yanked=yanked, frozen=frozen)
        self.assertLess(time.time() - t0, 1.0)
        self.check(w, got)


def random_world(rnd, shared_windows=False):
    names = ["p%d" % i for i in range(rnd.randint(1, 3))]
    pkgs = sorted({(rnd.choice(ECOS), rnd.choice(names)) for _ in range(rnd.randint(1, 5))})
    releases = {p: vsort(p[0], {"%d.%d.%d" % (rnd.randint(0, 2), rnd.randint(0, 12), rnd.randint(0, 2))
                                for _ in range(rnd.randint(2, 9))}) for p in pkgs}
    advisories = {}
    for i in range(rnd.randint(1, 7)):
        p = rnd.choice(pkgs)
        ranges = []
        for _ in range(rnd.randint(1, 3)):
            vs = vsort(p[0], {rnd.choice(releases[p] + ["0.0.0", "3.0.0"]) for _ in range(2)})
            lo = rnd.choice([None] + vs[:1])
            hi = rnd.choice([None] + vs[-1:]) if len(vs) > 1 or lo is None else None
            if lo is not None and hi is not None and vcmp(p[0], lo, hi) >= 0:
                hi = None
            ranges.append(rng(lo, hi))
        advisories["A%d" % i] = adv(p, ranges, rnd.choice([0, 30, 40, 69, 70, 89, 90, 100, rnd.randint(0, 100)]),
                                    rnd.choice([None, None, 0, 5, 40]))
    deployments = {}
    common = rnd.sample(range(7), rnd.randint(1, 7))
    for i in range(rnd.randint(1, 8)):
        have = rnd.sample(pkgs, rnd.randint(0, len(pkgs)))
        deployments["d%d" % i] = dep(rnd.randint(1, 5), common if shared_windows else rnd.sample(range(7), rnd.randint(1, 7)),
                                     {p: rnd.choice(releases[p]) for p in have})
    day = rnd.randint(0, 60)
    exposures = build_exposures(deployments, advisories, day, lambda did, aid: rnd.randint(0, day))
    yanked = frozenset((p[0], p[1], v) for p in pkgs for v in releases[p] if rnd.random() < 0.15)
    frozen = frozenset(d for d in deployments if rnd.random() < 0.2)
    return day, rnd.choice([0, 1, 2, 3, 5, 8, 50]), deployments, exposures, releases, advisories, yanked, frozen


class Randomised(Checks):
    N = 300

    def test_R3_R4_rules_hold_on_random_worlds_with_slots_yanks_and_freezes(self):
        rnd = random.Random(20240601)
        for i in range(self.N):
            w = random_world(rnd)
            with self.subTest(world=i):
                self.check(w, self.run_plan(w))

    def test_R26_never_worse_than_starting_policy_on_random_worlds_same_windows_fix_by_far_or_past(self):
        rnd = random.Random(99)
        for i in range(self.N):
            w = random_world(rnd, shared_windows=True)
            day, slots, deployments, exposures, releases, advisories = w[:6]
            with self.subTest(world=i):
                for e in exposures:
                    e["fix_by"] = day - 1 - rnd.randint(0, 5) if rnd.random() < 0.5 else day + 60 + rnd.randint(0, 100)
                    e["overdue"] = day > e["fix_by"]
                got = self.check(w, self.run_plan(w))
                mine = closed_weight(got, day, deployments, exposures, advisories)
                base = closed_weight(baseline(*w), day, deployments, exposures, advisories)
                self.assertGreaterEqual(mine, base)


if __name__ == "__main__":
    unittest.main()
