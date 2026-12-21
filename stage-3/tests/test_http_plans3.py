"""H4 black-box tests: POST /plans with requirements (stage-3 "Requirements" and "Plans", rules 3 and 4)."""
import unittest

from tests.helpers import FEED, OPS, SCANNER, ServerCase


def rq(package, introduced, fixed):
    return {"package": package, "range": {"introduced": introduced, "fixed": fixed}}


class PlansWithRequirements(ServerCase):
    """libz, api and worker at 1.0.0; both clients require libz below 1.1.0; A1 covers libz below 1.1.0;
    api 2.0.0 requires libz from 1.1.0; worker 2.0.0 requires libz from 1.1.0 up to but excluding 2.0.0."""

    def rel(self, eco, package, version, requires=()):
        body = {"ecosystem": eco, "package": package, "version": version, "day": 0, "requires": list(requires)}
        self.assertEqual(self.post("/releases", FEED, body)[0], 201)

    def setup_world(self, eco, deps=("d1",), yank=None):
        self.rel(eco, "libz", "1.0.0")
        self.rel(eco, "libz", "1.1.0")
        self.rel(eco, "libz", "2.0.0")
        self.rel(eco, "api", "1.0.0", [rq("libz", None, "1.1.0")])
        self.rel(eco, "api", "2.0.0", [rq("libz", "1.1.0", None)])
        self.rel(eco, "worker", "1.0.0", [rq("libz", None, "1.1.0")])
        self.rel(eco, "worker", "2.0.0", [rq("libz", "1.1.0", "2.0.0")])
        body = {"advisory_id": "A1", "ecosystem": eco, "package": "libz",
                "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 90, "likelihood": 100, "day": 0}
        self.assertEqual(self.post("/advisories", FEED, body)[0], 201)
        for d in deps:
            pk = [{"ecosystem": eco, "package": p, "version": "1.0.0"} for p in ("api", "libz", "worker")]
            self.assertEqual(self.post("/deployments/%s/scans" % d, SCANNER, {"day": 0, "packages": pk})[0], 200)

    def upgrades(self, slots):
        st, body = self.plan_at(slots)
        self.assertEqual(st, 201, body)
        return sorted((u["deployment_id"], u["package"], u["version"]) for u in body["plan"]["upgrades"])

    def plan_at(self, slots):
        self.day = getattr(self, "day", 0) + 7
        return self.post("/plans", OPS, {"day": self.day, "slots": slots})

    def test_T4_two_slots_close_nothing_and_break_nothing(self):
        for eco in ("plain", "wren"):
            with self.subTest(eco=eco):
                self.srv.reset()
                self.day = 0
                self.setup_world(eco)
                self.assertEqual(self.upgrades(2), [])

    def test_T4_three_slots_take_the_whole_set(self):
        for eco in ("plain", "wren"):
            with self.subTest(eco=eco):
                self.srv.reset()
                self.day = 0
                self.setup_world(eco)
                self.assertEqual(self.upgrades(3), [("d1", "api", "2.0.0"), ("d1", "libz", "1.1.0"), ("d1", "worker", "2.0.0")])

    def test_T4_more_slots_do_not_change_it(self):
        self.setup_world("wren")
        self.assertEqual(self.upgrades(10), [("d1", "api", "2.0.0"), ("d1", "libz", "1.1.0"), ("d1", "worker", "2.0.0")])

    def test_T4_wren_sets_share_slots_across_deployments(self):
        self.setup_world("wren", deps=("d1", "d3"))
        self.assertEqual(len(self.upgrades(3)), 6)

    def test_T4_plain_sets_take_a_slot_per_upgrade(self):
        self.setup_world("plain", deps=("d1", "d3"))
        self.assertEqual(len(self.upgrades(5)), 3)

    def test_T4_a_yanked_companion_is_replaced_or_the_set_fails(self):
        self.setup_world("wren")
        self.assertEqual(self.post("/yanks", FEED, {"ecosystem": "wren", "package": "worker", "version": "2.0.0", "day": 0})[0], 200)
        self.assertEqual(self.upgrades(3), [])


if __name__ == "__main__":
    unittest.main()
