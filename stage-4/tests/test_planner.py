"""Stage-3 unit tests for app.planner.plan (stage-1 §1, §10, §14 as changed by stage-2 "Plans"/"A starting
policy" and by stage-3 "Plans" and "A starting policy"; yanks; freezes).

THE CONTRACT UNDER TEST (the test-writer defines it; the planner builder implements it)

  plan(day, slots, deployments, exposures, releases, advisories, yanked=frozenset(), frozen=frozenset())
      -> [{"deployment_id", "ecosystem", "package", "version"}]

A package is identified by KEY = (ecosystem, name), ecosystem in plain|wren|heron|crane.

  deployments {id: {criticality, windows, packages: {KEY: version_text}}}
  exposures   [{deployment_id, advisory_id, ecosystem, package, version, opened_day, fix_by,
                exploited, overdue, via}]                                   (the open ones)
  releases    {KEY: [{"version": text as released, "requires": [REQ, ...]}]}
              REQ = {"package": name, "range": {"introduced": text|None, "fixed": text|None}}   (same ecosystem)
  advisories  {id: {ecosystem, package, ranges, severity, exploited_day}}
  yanked      set of (ecosystem, package, release_text as in releases): never named by an upgrade
  frozen      set of deployment ids frozen on `day`: they get no upgrade

CONSISTENCY (stage-3 rule 3, third sentence). For one deployment, all its upgrades in the plan are carried out at
the same time. In the state after that, for the deployment's packages:
  (a) every requirement of the release of an UPGRADED package holds, and
  (b) every requirement ON an upgraded package, listed by the release of any package the deployment runs after
      the upgrades, holds.
A requirement holds when the deployment runs the required package (same ecosystem) at a version inside its range:
a requirement on a package the deployment does not run does not hold. Requirements between packages that are not
upgraded and name no upgraded package are not looked at.

RULE 3 also keeps: windows, not frozen, only run packages, released, not yanked, newer in the ecosystem's order,
one upgrade per (deployment, package), slots used <= slots. There is NO rule that an upgrade must itself close an
exposure (the companions of a set close nothing themselves).
RULE 4 (replaced): the plan takes fewer than `slots` slots only when no SET of upgrades of ONE deployment, which
rule 3 allows to be added to the plan together (on top of that deployment's upgrades already in the plan, never a
second upgrade of the same package, slots of plan+set <= slots), would close an open exposure that the plan has not
closed yet.
SLOTS (stage 2): plain upgrades take one slot each; wren/heron/crane upgrades of one package to the same version
take one slot together, across deployments.
"BETTER THAN THE STARTING POLICY": the planner's closed weight is never below the stage-3 section 14 policy
(`baseline` below; worlds where the policy's set choice is ambiguous are skipped).

Every version is compared in its ecosystem's order. To stay independent of app.versions this file carries its own
ordering for the restricted version shapes it uses. The function is pure: it must not change its arguments.
"""
import copy
import itertools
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
    """Normalise {KEY|name: [text | {"version", "requires"}]} to {KEY: [{"version", "requires"}]}."""
    out = {}
    for k, vs in releases.items():
        out[K(k)] = [dict(v) if isinstance(v, dict) else {"version": v, "requires": []} for v in vs]
    return out


def texts(rel, k):
    return [r["version"] for r in rel.get(k, [])]


def requires_of(rel, k, v):
    """Requirements of the release of version v (same version) of k; [] when not found."""
    for r in rel.get(k, []):
        if vcmp(k[0], r["version"], v) == 0:
            return r["requires"]
    return []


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


def run_via(deployments, did, eco):
    """Not used by the planner contract: via is informational; compute it only for completeness."""
    return []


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
                            "exploited": a["exploited_day"] is not None, "overdue": day > fb, "via": [k[1]]})
    return out


def usable(k, cur, rel, yanked):
    """Released, not yanked, newer than cur in the ecosystem's order (texts as released)."""
    return [v for v in texts(rel, k) if vcmp(k[0], v, cur) > 0 and (k[0], k[1], v) not in yanked]


def holds(deployment_packages, eco, req):
    v = deployment_packages.get((eco, req["package"]))
    return v is not None and inside(eco, v, [req["range"]])


def consistent(packages, ups, rel):
    """packages {KEY: version} of one deployment; ups {KEY: new version}. Stage-3 rule 3, third sentence."""
    after = dict(packages)
    after.update(ups)
    for k, v in ups.items():
        for req in requires_of(rel, k, v):
            if not holds(after, k[0], req):
                return False
    upgraded = {(k[0], k[1]) for k in ups}
    for k, v in after.items():
        for req in requires_of(rel, k, v):
            if (k[0], req["package"]) in upgraded and not holds(after, k[0], req):
                return False
    return True


def canon(k, v, rel):
    return next(t for t in texts(rel, k) if vcmp(k[0], t, v) == 0)


def slot_count(upgrades, rel):
    """upgrades: iterable of (deployment_id, KEY, version)."""
    used = set()
    for i, (d, k, v) in enumerate(upgrades):
        used.add(("plain", d, k) if k[0] == "plain" else (k, canon(k, v, rel)))
    return len(used)


def plan_triples(plan):
    return [(u["deployment_id"], (u["ecosystem"], u["package"]), u["version"]) for u in plan]


def closes(e, deployments, ups_by_dep, advisories):
    """Does the deployment's chosen upgrade set take the exposure's package out of the advisory's ranges?"""
    k = (e["ecosystem"], e["package"])
    v = ups_by_dep.get(e["deployment_id"], {}).get(k)
    return v is not None and not inside(k[0], v, advisories[e["advisory_id"]]["ranges"])


def by_dep(triples):
    out = {}
    for d, k, v in triples:
        out.setdefault(d, {})[k] = v
    return out


def addable_sets(day, slots, deployments, exposures, rel, advisories, yanked, frozen, plan_tr, did, max_size=None):
    """All non-empty sets of upgrades of deployment `did`, on top of the plan, allowed by rule 3, as {KEY: version}."""
    d = deployments[did]
    if day % 7 not in d["windows"] or did in frozen:
        return
    have = by_dep(plan_tr).get(did, {})
    free = [k for k in sorted(d["packages"]) if k not in have]
    options = [[None] + usable(k, d["packages"][k], rel, yanked) for k in free]
    for combo in itertools.product(*options):
        chosen = {k: v for k, v in zip(free, combo) if v is not None}
        if not chosen or (max_size is not None and len(chosen) > max_size):
            continue
        allv = dict(have)
        allv.update(chosen)
        if not consistent(d["packages"], allv, rel):
            continue
        if slot_count(plan_tr + [(did, k, v) for k, v in chosen.items()], rel) > slots:
            continue
        yield chosen


def closed_weight(upgrades, day, deployments, exposures, advisories):
    ubd = by_dep(plan_triples(upgrades))
    return sum(weight(e, deployments, advisories, day) for e in exposures if closes(e, deployments, ubd, advisories))


def baseline(day, slots, deployments, exposures, releases, advisories, yanked=frozenset(), frozen=frozenset(), first_tie=False):
    """Stage-3 "A starting policy". Returns the list of upgrades, or None when a set choice is ambiguous."""
    rel = nr(releases)
    order = sorted((e for e in exposures if day % 7 in deployments[e["deployment_id"]]["windows"]
                    and e["deployment_id"] not in frozen),
                   key=lambda e: (-weight(e, deployments, advisories, day), e["deployment_id"], e["advisory_id"]))
    plan_tr = []

    def ubd():
        return by_dep(plan_tr)

    while True:
        added = False
        for e in order:                                              # one walk
            a = advisories[e["advisory_id"]]
            k = akey(a)
            did = e["deployment_id"]
            if k in ubd().get(did, {}):
                continue
            d = deployments[did]
            cur = d["packages"][k]
            for v in vsort(k[0], [v for v in usable(k, cur, rel, yanked) if not inside(k[0], v, a["ranges"])]):
                allv = dict(ubd().get(did, {}))
                allv[k] = v
                if consistent(d["packages"], allv, rel) and slot_count(plan_tr + [(did, k, v)], rel) <= slots:
                    plan_tr.append((did, k, v))
                    added = True
                    break
        if added:
            continue
        for e in order:                                              # the first exposure a set would close
            did = e["deployment_id"]
            if closes(e, deployments, ubd(), advisories):
                continue
            a = advisories[e["advisory_id"]]
            k = akey(a)
            sets = [s for s in addable_sets(day, slots, deployments, exposures, rel, advisories, yanked, frozen, plan_tr, did)
                    if k in s and not inside(k[0], s[k], a["ranges"])]
            if not sets:
                continue
            least = min(len(s) for s in sets)
            best = [s for s in sets if len(s) == least]
            if len(best) > 1 and not first_tie:
                return None
            plan_tr += [(did, kk, vv) for kk, vv in sorted(best[0].items())]
            break
        else:
            break
    return [{"deployment_id": d, "ecosystem": k[0], "package": k[1], "version": v} for d, k, v in plan_tr]


def rng(i, f):
    return {"introduced": i, "fixed": f}


def dep(crit=3, windows=(0,), packages=None):
    return {"criticality": crit, "windows": list(windows), "packages": {K(k): v for k, v in (packages or {}).items()}}


def adv(pkg="libz", ranges=None, severity=75, exploited_day=None):
    eco, name = K(pkg)
    return {"ecosystem": eco, "package": name,
            "ranges": ranges if ranges is not None else [rng("1.0.0", "1.2.0")],
            "severity": severity, "exploited_day": exploited_day}


def req(package, introduced=None, fixed=None):
    return {"package": package, "range": rng(introduced, fixed)}


def rv(version, *requires):
    return {"version": version, "requires": list(requires)}


def world(day, slots, deployments, advisories, releases, yanked=(), frozen=(), opened=0):
    ex = build_exposures(deployments, advisories, day, opened)
    return (day, slots, deployments, ex, nr(releases), advisories, frozenset(yanked), frozenset(frozen))


class Checks(unittest.TestCase):
    def check(self, w, plan):
        """Stage-3 rules 3 and 4."""
        day, slots, deployments, exposures, releases, advisories = w[:6]
        yanked = w[6] if len(w) > 6 else frozenset()
        frozen = w[7] if len(w) > 7 else frozenset()
        rel = nr(releases)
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
            self.assertIn(v, texts(rel, k), "version not released (as written)")
            self.assertNotIn((k[0], k[1], v), yanked, "yanked release named")
            self.assertGreater(vcmp(k[0], v, deployments[d]["packages"][k]), 0, "not newer")
        tr = plan_triples(plan)
        for d, ups in by_dep(tr).items():
            self.assertTrue(consistent(deployments[d]["packages"], ups, rel), "requirements broken on %s after %s" % (d, ups))
        used = slot_count(tr, rel)
        self.assertLessEqual(used, slots, "plan takes more slots than allowed")
        if used < slots:
            ubd = by_dep(tr)
            for e in exposures:
                if closes(e, deployments, ubd, advisories):
                    continue
                did = e["deployment_id"]
                for s in addable_sets(day, slots, deployments, exposures, rel, advisories, yanked, frozen, tr, did):
                    ubd2 = dict(ubd)
                    ubd2[did] = dict(ubd.get(did, {}))
                    ubd2[did].update(s)
                    self.assertFalse(closes(e, deployments, ubd2, advisories),
                                     "slots left unused while %s could close %s/%s" % (s, did, e["advisory_id"]))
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
        releases = {p: [rv("%d.%d.0" % (m, n), *[req(q[1], None, None) for q in rnd.sample([x for x in pkgs if x[0] == p[0] and x != p], 1)
                                               if rnd.random() < 0.3])
                        for m in range(1, 4) for n in range(10)] for p in pkgs}
        advisories = {"A%03d" % i: adv(rnd.choice(pkgs), [rng(None, "%d.%d.0" % (rnd.randint(1, 3), rnd.randint(1, 9)))],
                                       severity=rnd.randint(0, 100), exploited_day=rnd.choice([None, 0])) for i in range(600)}
        deployments = {"d%03d" % i: dep(rnd.randint(1, 5), range(7), {p: "1.0.0" for p in rnd.sample(pkgs, 30)}) for i in range(300)}
        yanked = {(p[0], p[1], rnd.choice(releases[p])["version"]) for p in pkgs}
        frozen = {"d%03d" % i for i in range(0, 300, 7)}
        w = world(3, 1000, deployments, advisories, releases, yanked, frozen)
        t0 = time.time()
        got = planner.plan(3, 1000, copy.deepcopy(deployments), w[3], w[4], advisories, yanked=yanked, frozen=frozen)
        self.assertLess(time.time() - t0, 1.0)
        for u in got:
            self.assertNotIn(u["deployment_id"], frozen)


ALL = range(7)


class Requirements(Checks):
    """The stage-3 example: libz, api and worker at 1.0.0; both clients require libz below 1.1.0; an advisory covers libz
    below 1.1.0; api 2.0.0 requires libz from 1.1.0; worker 2.0.0 requires libz from 1.1.0 up to but excluding 2.0.0."""

    def releases(self, eco="plain", extra=None):
        v = {"plain": ("1.0.0", "1.1.0", "2.0.0"), "wren": ("1.0.0", "1.1.0", "2.0.0")}[eco]
        r = {(eco, "libz"): [rv(v[0]), rv(v[1]), rv(v[2])],
             (eco, "api"): [rv(v[0], req("libz", None, v[1])), rv(v[2], req("libz", v[1], None))],
             (eco, "worker"): [rv(v[0], req("libz", None, v[1])), rv(v[2], req("libz", v[1], v[2]))]}
        r.update(extra or {})
        return r

    def deployments(self, n=1, eco="plain", crit=3):
        return {"d%d" % i: dep(crit, ALL, {(eco, "libz"): "1.0.0", (eco, "api"): "1.0.0", (eco, "worker"): "1.0.0"}) for i in range(1, n + 1)}

    def adv(self, eco="plain"):
        return {"A1": adv((eco, "libz"), [rng(None, "1.1.0")], 80)}

    def test_T4_three_slots_close_it_with_both_clients_and_libz(self):
        got = self.go(world(0, 3, self.deployments(), self.adv(), self.releases()))
        self.assertEqual(ups(got), [("d1", "plain", "api", "2.0.0"), ("d1", "plain", "libz", "1.1.0"), ("d1", "plain", "worker", "2.0.0")])

    def test_T4_more_slots_do_not_change_the_one_valid_set(self):
        got = self.go(world(0, 10, self.deployments(), self.adv(), self.releases()))
        self.assertEqual(ups(got), [("d1", "plain", "api", "2.0.0"), ("d1", "plain", "libz", "1.1.0"), ("d1", "plain", "worker", "2.0.0")])

    def test_T4_two_slots_may_leave_it_open_and_never_break_a_requirement(self):
        for slots in (0, 1, 2):
            with self.subTest(slots=slots):
                got = self.go(world(0, slots, self.deployments(), self.adv(), self.releases()))
                self.assertEqual(got, [])           # every single or pair upgrade breaks a requirement

    def test_T4_libz_2_0_0_is_never_chosen_because_it_breaks_the_worker(self):
        for slots in (3, 4, 9):
            got = self.go(world(0, slots, self.deployments(), self.adv(), self.releases()))
            self.assertNotIn(("d1", "plain", "libz", "2.0.0"), ups(got))

    def test_T4_companions_close_nothing_but_are_part_of_the_plan(self):
        got = self.go(world(0, 3, self.deployments(), self.adv(), self.releases()))
        self.assertEqual(len(got), 3)

    def test_T4_sets_of_a_shared_ecosystem_share_slots_across_deployments(self):
        got = self.go(world(0, 3, self.deployments(2, "wren"), self.adv("wren"), self.releases("wren")))
        self.assertEqual(len(got), 6)
        self.assertEqual({u["deployment_id"] for u in got}, {"d1", "d2"})

    def test_T4_plain_sets_take_a_slot_per_upgrade(self):
        self.assertEqual(len(self.go(world(0, 3, self.deployments(2), self.adv(), self.releases()))), 3)
        self.assertEqual(len(self.go(world(0, 5, self.deployments(2), self.adv(), self.releases()))), 3)
        self.assertEqual(len(self.go(world(0, 6, self.deployments(2), self.adv(), self.releases()))), 6)

    def test_T4_a_requirement_on_a_package_the_deployment_does_not_run_blocks_the_upgrade(self):
        d = {"d1": dep(3, ALL, {"libz": "1.0.0"})}
        r = {"libz": [rv("1.0.0"), rv("1.1.0", req("ghost")), rv("1.2.0")]}
        a = {"A1": adv("libz", [rng(None, "1.1.0")], 80)}
        got = self.go(world(0, 1, d, a, r))
        self.assertEqual(ups(got), [("d1", "plain", "libz", "1.2.0")])          # 1.1.0 would break its own requirement
        r2 = {"libz": [rv("1.0.0"), rv("1.1.0", req("ghost"))]}
        self.assertEqual(self.go(world(0, 1, d, a, r2)), [])

    def test_T4_the_oldest_allowed_version_is_used_not_the_oldest_closing_one(self):
        d = {"d1": dep(3, ALL, {"libz": "1.0.0", "api": "1.0.0"})}
        r = {"libz": [rv("1.0.0"), rv("1.1.0"), rv("1.2.0"), rv("1.3.0")],
             "api": [rv("1.0.0", req("libz", None, "1.3.0"))]}
        a = {"A1": adv("libz", [rng(None, "1.1.0")], 80)}
        got = self.go(world(0, 1, d, a, r))
        self.assertEqual(ups(got), [("d1", "plain", "libz", "1.1.0")])
        a = {"A1": adv("libz", [rng(None, "1.3.0")], 80)}
        got = self.go(world(0, 2, d, a, r))
        self.assertEqual(ups(got), [])            # the only closing release, 1.3.0, breaks api 1.0.0 and api has no newer release

    def test_T4_requirements_on_an_upgraded_package_are_judged_after_the_upgrade(self):
        d = {"d1": dep(3, ALL, {"libz": "1.0.0", "api": "1.0.0"})}
        r = {"libz": [rv("1.0.0"), rv("1.2.0")], "api": [rv("1.0.0", req("libz", "1.0.0", "1.1.0")), rv("1.1.0", req("libz", "1.2.0", None))]}
        a = {"A1": adv("libz", [rng(None, "1.2.0")], 80)}
        got = self.go(world(0, 2, d, a, r))
        self.assertEqual(ups(got), [("d1", "plain", "api", "1.1.0"), ("d1", "plain", "libz", "1.2.0")])
        self.assertEqual(self.go(world(0, 1, d, a, r)), [])

    def test_T4_a_non_upgraded_package_whose_requirement_already_fails_is_not_our_business(self):
        d = {"d1": dep(3, ALL, {"libz": "1.0.0", "api": "1.0.0", "tool": "1.0.0"})}
        r = {"libz": [rv("1.0.0"), rv("1.1.0")], "api": [rv("1.0.0", req("libz", "1.0.0", None))],
             "tool": [rv("1.0.0", req("api", "2.0.0", None))]}      # tool's requirement on api (not upgraded) fails already
        a = {"A1": adv("libz", [rng(None, "1.1.0")], 80)}
        self.assertEqual(ups(self.go(world(0, 1, d, a, r))), [("d1", "plain", "libz", "1.1.0")])

    def test_T12_a_yanked_companion_release_is_replaced_by_another(self):
        extra = {("plain", "api"): [rv("1.0.0", req("libz", None, "1.1.0")), rv("2.0.0", req("libz", "1.1.0", None)),
                                    rv("2.1.0", req("libz", "1.1.0", None))]}
        w = world(0, 3, self.deployments(), self.adv(), self.releases(extra=extra), yanked={("plain", "api", "2.0.0")})
        got = self.go(w)
        self.assertEqual(ups(got), [("d1", "plain", "api", "2.1.0"), ("d1", "plain", "libz", "1.1.0"), ("d1", "plain", "worker", "2.0.0")])

    def test_T12_a_yanked_only_companion_means_no_set(self):
        w = world(0, 3, self.deployments(), self.adv(), self.releases(), yanked={("plain", "worker", "2.0.0")})
        self.assertEqual(self.go(w), [])

    def test_T12_frozen_deployment_gets_no_set_the_other_does(self):
        w = world(0, 3, self.deployments(2), self.adv(), self.releases(), frozen={"d1"})
        self.assertEqual({u["deployment_id"] for u in self.go(w)}, {"d2"})

    def test_T4_the_set_for_the_heaviest_exposure_is_taken_first(self):
        deps = self.deployments(2)
        deps["d2"]["criticality"] = 5
        got = self.go(world(0, 3, deps, self.adv(), self.releases()))
        self.assertEqual({u["deployment_id"] for u in got}, {"d2"})

    def test_T5_baseline_helper_matches_the_example(self):
        w = world(0, 3, self.deployments(), self.adv(), self.releases())
        self.assertEqual(ups(baseline(*w)), [("d1", "plain", "api", "2.0.0"), ("d1", "plain", "libz", "1.1.0"), ("d1", "plain", "worker", "2.0.0")])


def random_world(rnd, shared_windows=False):
    names = ["p%d" % i for i in range(rnd.randint(1, 3))]
    pkgs = sorted({(rnd.choice(ECOS), rnd.choice(names)) for _ in range(rnd.randint(1, 4))})
    vers = {p: vsort(p[0], {"%d.%d.%d" % (rnd.randint(0, 2), rnd.randint(0, 6), rnd.randint(0, 1))
                            for _ in range(rnd.randint(2, 5))}) for p in pkgs}
    releases = {}
    for p in pkgs:
        entries = []
        for v in vers[p]:
            rs = []
            for q in rnd.sample([x for x in pkgs if x[0] == p[0] and x != p], min(2, len([x for x in pkgs if x[0] == p[0] and x != p]))):
                if rnd.random() < 0.45:
                    lo, hi = sorted(rnd.sample(vers[q] + ["0.0.0", "3.0.0"], 2), key=cmp_to_key(lambda a, b, e=q[0]: vcmp(e, a, b)))
                    if vcmp(q[0], lo, hi) >= 0:
                        lo, hi = None, hi
                    rs.append(req(q[1], rnd.choice([None, lo]), rnd.choice([None, hi])))
            entries.append(rv(v, *rs))
        releases[p] = entries
    advisories = {}
    for i in range(rnd.randint(1, 5)):
        p = rnd.choice(pkgs)
        ranges = []
        for _ in range(rnd.randint(1, 2)):
            vs = vsort(p[0], {rnd.choice(vers[p] + ["0.0.0", "3.0.0"]) for _ in range(2)})
            lo = rnd.choice([None] + vs[:1])
            hi = rnd.choice([None] + vs[-1:]) if len(vs) > 1 or lo is None else None
            if lo is not None and hi is not None and vcmp(p[0], lo, hi) >= 0:
                hi = None
            ranges.append(rng(lo, hi))
        advisories["A%d" % i] = adv(p, ranges, rnd.choice([0, 30, 40, 69, 70, 89, 90, 100, rnd.randint(0, 100)]),
                                    rnd.choice([None, None, 0, 5, 40]))
    deployments = {}
    common = rnd.sample(range(7), rnd.randint(1, 7))
    for i in range(rnd.randint(1, 5)):
        have = rnd.sample(pkgs, rnd.randint(0, len(pkgs)))
        deployments["d%d" % i] = dep(rnd.randint(1, 5), common if shared_windows else rnd.sample(range(7), rnd.randint(1, 7)),
                                     {p: rnd.choice(vers[p]) for p in have})
    day = rnd.randint(0, 60)
    exposures = build_exposures(deployments, advisories, day, lambda did, aid: rnd.randint(0, day))
    yanked = frozenset((p[0], p[1], v) for p in pkgs for v in vers[p] if rnd.random() < 0.1)
    frozen = frozenset(d for d in deployments if rnd.random() < 0.15)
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
                bl = baseline(*w)
                if bl is None:
                    continue
                self.assertGreaterEqual(mine, closed_weight(bl, day, deployments, exposures, advisories))


if __name__ == "__main__":
    unittest.main()
