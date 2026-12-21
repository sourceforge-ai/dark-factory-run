"""K5 tests: the planner with ACCEPTED exposures (stage-4 spec "Accepted risk" and "A starting policy").

CONTRACT (extends stage 3's, see test_planner.py header):
  plan(day, slots, deployments, exposures, releases, advisories, yanked=frozenset(), frozen=frozenset(), accepted=frozenset())
  accepted: set of (deployment_id, advisory_id) pairs whose exposure is accepted on the plan's day. `exposures` still lists
  every open exposure (accepted ones too); the planner must
    * not count an accepted exposure for rule 4 (slots may stay unused when only accepted exposures could be closed),
    * leave it off the starting-policy list (and off the set search),
    * give it no value (weight 0) in its own optimisation,
    * still be free to plan an upgrade for other reasons (e.g. the package also has an unaccepted exposure, or the upgrade
      is a companion of a set).
The stage-3 tests in test_planner.py keep applying with accepted = frozenset().
Over HTTP: an acceptance of the pair with from <= plan day <= until keeps the exposure out of the plan; an acceptance that
ended before the day, or begins after it, does not.
"""
import copy
import random
import time
import unittest

from app import planner
from tests.helpers import OPS, T1, ServerCase
from tests.test_closing2 import ALL, world as http_world
from tests.test_planner import (ECOS, Checks, adv, baseline as baseline_all, build_exposures, closed_weight, dep, nr, random_world,
                                req, rng, rv, ups)
from tests.test_planner import world as unit_world


def pair(e):
    return (e["deployment_id"], e["advisory_id"])


def world4(day, slots, deployments, advisories, releases, accepted=(), yanked=(), frozen=(), opened=0):
    w = unit_world(day, slots, deployments, advisories, releases, yanked, frozen, opened)
    return w + (frozenset(accepted),)


class Checks4(Checks):
    def visible(self, w):
        acc = w[8] if len(w) > 8 else frozenset()
        return w[:3] + ([e for e in w[3] if pair(e) not in acc],) + w[4:8]

    def check(self, w, plan):
        return Checks.check(self, self.visible(w), plan)

    def run_plan(self, w):
        args = copy.deepcopy(w)
        day, slots, deployments, exposures, releases, advisories = args[:6]
        got = planner.plan(day, slots, deployments, exposures, releases, advisories, yanked=args[6], frozen=args[7], accepted=args[8])
        self.assertEqual(args, copy.deepcopy(w), "planner mutated its input")
        return got

    def go(self, w):
        return self.check(w, self.run_plan(w))


class Hand(Checks4):
    def one_pkg(self, crits, acc, slots=5, sev=None):
        deps = {"d%d" % i: dep(c, ALL, {"libz": "1.0.0"}) for i, c in enumerate(crits, 1)}
        a = {"A1": adv("libz", [rng(None, "2.0.0")], 80)}
        r = {"libz": [rv("1.0.0"), rv("2.0.0")]}
        return world4(0, slots, deps, a, r, accepted=acc)

    def test_K5_an_accepted_exposure_gets_no_upgrade(self):
        self.assertEqual(self.go(self.one_pkg([3], {("d1", "A1")})), [])

    def test_K5_only_the_accepted_pair_is_left_off(self):
        got = self.go(self.one_pkg([3, 3, 3], {("d2", "A1")}))
        self.assertEqual(sorted(u["deployment_id"] for u in got), ["d1", "d3"])

    def test_K5_the_slot_goes_to_the_exposure_that_is_not_accepted(self):
        got = self.go(self.one_pkg([5, 1], {("d1", "A1")}, slots=1))
        self.assertEqual([u["deployment_id"] for u in got], ["d2"])

    def test_K5_unused_slots_are_fine_when_only_accepted_exposures_could_be_closed(self):
        w = self.one_pkg([2, 2], {("d1", "A1"), ("d2", "A1")}, slots=9)
        self.assertEqual(self.go(w), [])

    def test_K5_an_acceptance_is_for_the_pair_only(self):
        deps = {"d1": dep(3, ALL, {"libz": "1.0.0"}), "d2": dep(3, ALL, {"libz": "1.0.0"})}
        a = {"A1": adv("libz", [rng(None, "2.0.0")], 80), "A2": adv("libz", [rng(None, "1.5.0")], 80)}
        r = {"libz": [rv("1.0.0"), rv("1.5.0"), rv("2.0.0")]}
        # (d1, A1) accepted but (d1, A2) is not: libz on d1 is still upgraded (closes A2 with 1.5.0 or A1+A2 with 2.0.0)
        got = self.go(world4(0, 5, deps, a, r, accepted={("d1", "A1")}))
        self.assertEqual({u["deployment_id"] for u in got}, {"d1", "d2"})
        # all of d1's exposures accepted: only d2
        got = self.go(world4(0, 5, deps, a, r, accepted={("d1", "A1"), ("d1", "A2")}))
        self.assertEqual({u["deployment_id"] for u in got}, {"d2"})

    def test_K5_the_starting_policy_leaves_accepted_exposures_off_its_list(self):
        w = self.one_pkg([5, 3, 1], {("d1", "A1")}, slots=1)
        visible = Checks4.visible(self, w)
        self.assertEqual([u["deployment_id"] for u in baseline_all(*visible)], ["d2"])
        self.assertEqual([u["deployment_id"] for u in self.go(w)], ["d2"])

    def test_K5_an_upgrade_for_another_reason_may_still_name_an_accepted_exposure_package(self):
        # d1's A1 is accepted, but A2 (same package) is not: the one upgrade closes both; nothing forbids planning it
        deps = {"d1": dep(3, ALL, {"libz": "1.0.0"})}
        a = {"A1": adv("libz", [rng(None, "2.0.0")], 80), "A2": adv("libz", [rng(None, "1.5.0")], 80)}
        r = {"libz": [rv("1.0.0"), rv("1.5.0"), rv("2.0.0")]}
        got = self.go(world4(0, 1, deps, a, r, accepted={("d1", "A1")}))
        self.assertEqual([(u["package"], u["version"]) for u in got], [("libz", "1.5.0")] if got[0]["version"] == "1.5.0" else [("libz", "2.0.0")])
        self.assertEqual(len(got), 1)

    def test_K5_accepted_exposures_have_no_value_in_the_choice_between_packages(self):
        # one slot: d1's libz exposure is heavy but accepted, d2's libq exposure is light: libq wins
        deps = {"d1": dep(5, ALL, {"libz": "1.0.0"}), "d2": dep(1, ALL, {"libq": "1.0.0"})}
        a = {"A1": adv("libz", [rng(None, "2.0.0")], 100), "B1": adv("libq", [rng(None, "2.0.0")], 10)}
        r = {"libz": [rv("1.0.0"), rv("2.0.0")], "libq": [rv("1.0.0"), rv("2.0.0")]}
        got = self.go(world4(0, 1, deps, a, r, accepted={("d1", "A1")}))
        self.assertEqual([u["deployment_id"] for u in got], ["d2"])

    def test_K5_a_set_is_not_searched_for_an_accepted_exposure(self):
        # the stage-3 example: closing the exposure needs libz + api + worker; accepted, so nothing is planned (3 slots free)
        v = ("1.0.0", "1.1.0", "2.0.0")
        deps = {"d1": dep(3, ALL, {"libz": v[0], "api": v[0], "worker": v[0]})}
        r = {"libz": [rv(v[0]), rv(v[1]), rv(v[2])],
             "api": [rv(v[0], req("libz", None, v[1])), rv(v[2], req("libz", v[1], None))],
             "worker": [rv(v[0], req("libz", None, v[1])), rv(v[2], req("libz", v[1], v[2]))]}
        a = {"A1": adv("libz", [rng(None, v[1])], 80)}
        self.assertEqual(self.go(world4(0, 3, deps, a, r, accepted={("d1", "A1")})), [])
        self.assertEqual(len(self.go(world4(0, 3, deps, a, r))), 3)

    def test_K5_an_accepted_exposure_does_not_stop_a_set_for_another_exposure(self):
        v = ("1.0.0", "1.1.0", "2.0.0")
        deps = {"d1": dep(3, ALL, {"libz": v[0], "api": v[0], "worker": v[0]})}
        r = {"libz": [rv(v[0]), rv(v[1]), rv(v[2])],
             "api": [rv(v[0], req("libz", None, v[1])), rv(v[2], req("libz", v[1], None))],
             "worker": [rv(v[0], req("libz", None, v[1])), rv(v[2], req("libz", v[1], v[2]))]}
        a = {"A1": adv("libz", [rng(None, v[1])], 80), "A2": adv("libz", [rng(None, "1.0.5")], 50)}
        got = self.go(world4(0, 3, deps, a, r, accepted={("d1", "A1")}))
        self.assertEqual(len(got), 3)                      # A2 is open and needs the same set

    def test_K5_default_is_nothing_accepted(self):
        w = self.one_pkg([3, 3], set())
        got = planner.plan(w[0], w[1], copy.deepcopy(w[2]), copy.deepcopy(w[3]), copy.deepcopy(w[4]), copy.deepcopy(w[5]))
        self.assertEqual(len(got), 2)
        self.assertEqual(len(planner.plan(w[0], w[1], copy.deepcopy(w[2]), copy.deepcopy(w[3]), copy.deepcopy(w[4]), copy.deepcopy(w[5]),
                                          accepted=frozenset())), 2)

    def test_K5_accepted_pairs_that_are_not_open_exposures_are_ignored(self):
        w = self.one_pkg([3], {("d9", "A1"), ("d1", "ZZ")})
        self.assertEqual(len(self.go(w)), 1)

    def test_K5_frozen_yanked_and_accepted_together(self):
        deps = {"d1": dep(3, ALL, {"libz": "1.0.0"}), "d2": dep(3, ALL, {"libz": "1.0.0"}), "d3": dep(3, ALL, {"libz": "1.0.0"})}
        a = {"A1": adv("libz", [rng(None, "2.0.0")], 80)}
        r = {"libz": [rv("1.0.0"), rv("2.0.0"), rv("2.1.0")]}
        got = self.go(world4(0, 5, deps, a, r, accepted={("d1", "A1")}, yanked={("plain", "libz", "2.0.0")}, frozen={"d2"}))
        self.assertEqual(ups(got), [("d3", "plain", "libz", "2.1.0")])


def accepted_random_world(rnd, shared_windows=False):
    w = random_world(rnd, shared_windows)
    acc = frozenset(pair(e) for e in w[3] if rnd.random() < 0.3)
    return w + (acc,)


class Randomised(Checks4):
    N = 200

    def test_K5_rules_hold_on_random_worlds_with_accepted_exposures(self):
        rnd = random.Random(404)
        for i in range(self.N):
            w = accepted_random_world(rnd)
            with self.subTest(world=i):
                self.check(w, self.run_plan(w))

    def test_K5_never_worse_than_the_starting_policy_with_accepted_exposures(self):
        rnd = random.Random(405)
        for i in range(self.N):
            w = accepted_random_world(rnd, shared_windows=True)
            day, slots, deployments, exposures, releases, advisories = w[:6]
            with self.subTest(world=i):
                for e in exposures:
                    e["fix_by"] = day - 1 - rnd.randint(0, 5) if rnd.random() < 0.5 else day + 60 + rnd.randint(0, 100)
                    e["overdue"] = day > e["fix_by"]
                got = self.check(w, self.run_plan(w))
                visible = Checks4.visible(self, w)
                bl = baseline_all(*visible)
                if bl is None:
                    continue
                self.assertGreaterEqual(closed_weight(got, day, deployments, visible[3], advisories),
                                        closed_weight(bl, day, deployments, visible[3], advisories))

    def test_K5_everything_accepted_means_an_empty_plan_whatever_the_slots(self):
        rnd = random.Random(406)
        for i in range(60):
            w = random_world(rnd)
            w = w + (frozenset(pair(e) for e in w[3]),)
            with self.subTest(world=i):
                self.assertEqual(self.go(w), [])

    def test_K5_perf_large_world_with_accepted_exposures(self):
        rnd = random.Random(7)
        pkgs = [(rnd.choice(ECOS), "p%02d" % i) for i in range(100)]
        releases = {p: [rv("%d.%d.0" % (m, n)) for m in range(1, 4) for n in range(10)] for p in pkgs}
        advisories = {"A%03d" % i: adv(rnd.choice(pkgs), [rng(None, "%d.%d.0" % (rnd.randint(1, 3), rnd.randint(1, 9)))],
                                       severity=rnd.randint(0, 100), exploited_day=rnd.choice([None, 0])) for i in range(600)}
        deployments = {"d%03d" % i: dep(rnd.randint(1, 5), range(7), {p: "1.0.0" for p in rnd.sample(pkgs, 30)}) for i in range(300)}
        w = unit_world(3, 1000, deployments, advisories, releases)
        accepted = frozenset(pair(e) for e in w[3] if rnd.random() < 0.1)
        t0 = time.time()
        got = planner.plan(3, 1000, copy.deepcopy(deployments), w[3], w[4], advisories, yanked=frozenset(), frozen=frozenset(), accepted=accepted)
        self.assertLess(time.time() - t0, 1.0)
        self.assertTrue(got)


# --------------------------------------------------------------------------- over HTTP (needs POST /acceptances)
class Http(ServerCase):
    def setUp(self):
        super().setUp()
        self.srv.reset(http_world({"d1": (3, ALL), "d2": (3, ALL)}))
        for v in ("1.0.0", "2.0.0"):
            self.assertEqual(self.release(version=v)[0], 201)
        self.assertEqual(self.advisory("A1", "libz", [{"introduced": None, "fixed": "2.0.0"}], 80, 100, 0)[0], 201)
        for d in ("d1", "d2"):
            self.assertEqual(self.scan(d)[0], 200)

    def accept(self, d, until, day, token=OPS, expect=201):
        st, b = self.post("/acceptances", token, {"deployment_id": d, "advisory_id": "A1", "until": until, "day": day})
        self.assertEqual(st, expect, b)

    def planned(self, day, slots=5):
        st, b = self.plan(day, slots)
        self.assertEqual(st, 201, b)
        return sorted(u["deployment_id"] for u in b["plan"]["upgrades"])

    def test_K5_an_exposure_accepted_on_the_plan_day_is_not_planned(self):
        self.accept("d1", 10, 2)
        self.assertEqual(self.planned(2), ["d2"])

    def test_K5_acceptance_of_the_plan_day_itself_counts_from_and_until_inclusive(self):
        self.accept("d1", 4, 4)
        self.assertEqual(self.planned(4), ["d2"])

    def test_K5_an_acceptance_that_ended_before_the_day_counts_again(self):
        self.accept("d1", 3, 1)
        self.assertEqual(self.planned(4), ["d1", "d2"])

    def test_K5_the_last_day_of_the_acceptance_still_counts(self):
        self.accept("d1", 5, 1)
        self.assertEqual(self.planned(5), ["d2"])
        self.assertEqual(self.planned(6), ["d1", "d2"])

    def test_K5_an_acceptance_from_a_later_day_does_not_cover_an_earlier_plan(self):
        self.assertEqual(self.planned(5), ["d1", "d2"])
        self.accept("d1", 20, 7)
        self.assertEqual(self.planned(7), ["d2"])
        self.assertEqual(self.planned(21), ["d1", "d2"])

    def test_K5_the_plan_is_not_recomputed_by_a_later_acceptance(self):
        st, first = self.plan(3, 5)
        self.assertEqual(st, 201)
        self.accept("d1", 20, 3)
        st, again = self.plan(3, 5)             # a different key: the day already has a plan
        self.assertEqual((st, again["error"]["code"]), (409, "already_planned"))

    def test_K5_an_accepted_exposure_leaves_the_slot_to_the_others(self):
        self.accept("d1", 10, 2)
        self.assertEqual(self.planned(2, slots=1), ["d2"])

    def test_K5_a_team_may_accept_its_own_deployment_and_it_is_honoured(self):
        self.accept("d1", 10, 2, token=T1)
        self.assertEqual(self.planned(2), ["d2"])

    def test_K5_acceptance_of_one_pair_leaves_the_other_pair_planned(self):
        self.accept("d2", 10, 2)
        self.assertEqual(self.planned(2), ["d1"])

    def test_K5_accepting_does_not_close_the_exposure_or_change_what_runs(self):
        self.accept("d1", 10, 2)
        st, b = self.get("/exposures", OPS)
        self.assertEqual(len(b["exposures"]), 2)


if __name__ == "__main__":
    unittest.main()
