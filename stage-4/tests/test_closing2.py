"""Stage-2 closing sweep (test-writer): requirements the other stage-2 suites do not exercise over HTTP.

S8-S11  edge cases of every ecosystem's version grammar through POST /releases
S12     slot sharing and slot counting through POST /plans
S17     the section-14 walk: passed over exposures, yanked running release, freeze + window interplay
S15     stage-1 import and then stage-2 plans with ecosystems
S25     ecosystem filter values
"""
import copy
import itertools
import unittest

from tests.helpers import FEED, OPS, SCANNER, T1, Server, ServerCase, WORLD
from tests.test_import_stage1 import Stage1Server, scenario


def world(deps):
    """deps: {id: (criticality, windows)}, all in team t1."""
    return {"teams": [{"team_id": "t1", "token": T1}],
            "deployments": [{"deployment_id": d, "team_id": "t1", "criticality": c, "windows": list(w)} for d, (c, w) in sorted(deps.items())],
            "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS}


ALL = range(7)
_n = itertools.count()


class Base(ServerCase):
    def rel(self, eco, pkg, ver, day=0):
        body = {"package": pkg, "version": ver, "day": day}
        if eco:
            body["ecosystem"] = eco
        return self.post("/releases", FEED, body)

    def adv(self, aid, eco, pkg, rngs, sev=50, day=0):
        body = {"advisory_id": aid, "package": pkg, "ranges": rngs, "severity": sev, "likelihood": 10, "day": day}
        if eco:
            body["ecosystem"] = eco
        return self.post("/advisories", FEED, body)

    def run_scan(self, dep, entries, day=0):
        pk = [{"ecosystem": e, "package": p, "version": v} for e, p, v in entries]
        return self.post("/deployments/%s/scans" % dep, SCANNER, {"day": day, "packages": pk})

    def ok(self, resp, status=None):
        st, body = resp
        self.assertIn(st, (status,) if status else (200, 201), body)
        return body

    def slots(self, upgrades):
        used = set()
        for i, u in enumerate(upgrades):
            used.add((i,) if u["ecosystem"] == "plain" else (u["ecosystem"], u["package"], u["version"]))
        return len(used)

    def asked(self, day, slots):
        return self.ok(self.plan(day, slots), 201)["plan"]["upgrades"]


def rg(i, f):
    return {"introduced": i, "fixed": f}


class Grammar(Base):
    """Release texts through HTTP: valid ones are 201, invalid ones 422 (each in its own package)."""
    CASES = {
        "wren": (["1.0.0", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-0", "1.0.0-0.3.7", "1.0.0-x.7.z.92", "1.0.0+001", "1.0.0-rc.1+build.5",
                  "1.0.0-a-b", "1.0.0-01a", "1.0.0+20130313144700", "1.0.0-0.0"],
                 ["1.0", "1", "1.0.0.0", "01.0.0", "1.0.0-", "1.0.0-01", "1.0.0-a..b", "1.0.0-a.", "1.0.0+", "1.0.0+a.", "1.0.0-a+", "v1.0.0",
                  "1.0.0-a_b", "1.0.0 ", "1.0.0-1234567890", "1234567890.0.0"]),
        "heron": (["1", "1.0", "1.2.3.4.5", "2!1.0", "0!1.0", "1.0rc1", "1.0a2", "1.0b3", "1.0.dev4", "1.0.post5", "1.0.0.0.0"],
                  ["", "1.2.3.4.5.6", "000.1", "1.0rc01", "01!1.0", "1.0rc", "1.0x1", "1.0.rc1", "1.0dev1", "1.0post1", "1.0.dev", "1.0rc1.post1", "1.0.post1.dev2", "!1.0", "a!1.0",
                   "1.", ".1", "1..0", "1.0-1", "1.0+local", "v1.0"]),
        "crane": (["1", "1.0", "1.0-1", "1:2.0-1", "0:1.0", "1.0~rc1", "1.0+dfsg", "1.0a", "1.0-rc.2+exp", "1.0.0.0", "1~", "1.0-0", "007.1"],
                  ["", "a1.0", "1.0-1-2", "1.0 ", "1.0_x", "x:1.0", "1:", ":1.0", "1.0-", "-1", "1.0:2", "1:2:3", "01:1.0", "1234567890.0"]),
    }

    def test_S9_S10_S11_valid_and_invalid_release_texts(self):
        n = 0
        for eco, (good, bad) in self.CASES.items():
            for text in good:
                n += 1
                with self.subTest(eco=eco, valid=text):
                    st, body = self.rel(eco, "g%d" % n, text)
                    self.assertEqual(st, 201, body)
                    self.assertEqual(body["release"]["version"], text)
            for text in bad:
                n += 1
                with self.subTest(eco=eco, invalid=text):
                    st, body = self.rel(eco, "b%d" % n, text)
                    self.assertEqual((st, body["error"]["code"]), (422, "validation_failed"))

    def test_S8_plain_stays_strict(self):
        for text in ("1.0", "1.0.0-rc1", "01.0.0", "1.0.0+b", "1.0.0.0", "v1.0.0", "1.0.1234567890"):
            with self.subTest(text=text):
                self.assertEqual(self.rel(None, "p", text)[0], 422)
        self.assertEqual(self.rel(None, "p", "1.2.3")[0], 201)
        self.assertEqual(self.rel("plain", "p", "999999999.999999999.999999999")[0], 201)

    def test_S22_non_string_and_overlong_versions_are_422_in_every_ecosystem(self):
        for eco in (None, "plain", "wren", "heron", "crane"):
            for bad in (1, None, ["1.0.0"], {"a": 1}, True, "1" * 65, "1.0.0" + "0" * 70):
                with self.subTest(eco=eco, bad=bad):
                    st, body = self.post("/releases", FEED, dict({"package": "p", "version": bad, "day": 0}, **({"ecosystem": eco} if eco else {})))
                    self.assertEqual((st, body["error"]["code"]), (422, "validation_failed"))

    def test_S23_equivalent_spellings_are_already_released(self):
        for eco, a, b in (("heron", "2.0", "2.0.0"), ("heron", "1!2.0", "1!2.0.0.0"), ("heron", "1.0rc1", "1.0.0rc1"), ("crane", "1.2", "1.2-0"),
                          ("crane", "1.02", "1.2"), ("crane", "0:1.2", "1.2"), ("wren", "1.0.0+a", "1.0.0+b"), ("wren", "1.0.0-rc.1+x", "1.0.0-rc.1")):
            with self.subTest(eco=eco, a=a, b=b):
                name = "dup%d" % next(_n)
                self.ok(self.rel(eco, name, a), 201)
                st, body = self.rel(eco, name, b)
                self.assertEqual((st, body["error"]["code"]), (409, "already_released"))

    def test_S23_not_the_same_version(self):
        for eco, a, b in (("crane", "1.0", "1.0.0"), ("heron", "1.0rc1", "1.0"), ("wren", "1.0.0-1", "1.0.0-a"), ("crane", "1.0~a", "1.0"),
                          ("heron", "1.0.dev1", "1.0.dev2"), ("crane", "1.0-1", "1.0-2")):
            with self.subTest(eco=eco, a=a, b=b):
                name = "nd%d" % next(_n)
                self.ok(self.rel(eco, name, a), 201)
                self.ok(self.rel(eco, name, b), 201)

    def test_S25_ecosystem_filter_values(self):
        for v in ("", "PLAIN", "plain ", "pla", "all", "wren,heron", "%00", "1"):
            with self.subTest(value=v):
                st, body = self.get("/exposures?ecosystem=%s" % v.replace(" ", "%20"), OPS)
                self.assertEqual((st, body["error"]["code"]), (422, "validation_failed"))
        for v in ("plain", "wren", "heron", "crane"):
            self.assertEqual(self.get("/exposures?ecosystem=%s" % v, OPS)[0], 200)

    def test_S3_S4_exposures_are_ordered_by_deployment_then_advisory_across_ecosystems(self):
        self.srv.reset(world({"d1": (3, ALL), "d2": (3, ALL)}))
        pk = (("wren", "w", "1.0.0"), ("heron", "h", "1.0"), ("crane", "c", "1.0"), ("plain", "p", "1.0.0"))
        for e, p, v in pk:
            self.ok(self.rel(e, p, v), 201)
        for aid, (e, p, v) in zip(("A3", "A1", "A4", "A2"), pk):
            self.ok(self.adv(aid, e, p, [rg(None, None)]), 201)
        for d in ("d2", "d1"):
            self.ok(self.run_scan(d, pk))
        _, body = self.get("/exposures?limit=500", OPS)
        keys = [(e["deployment_id"], e["advisory_id"]) for e in body["exposures"]]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(len(keys), 8)
        self.assertEqual({e["advisory_id"]: e["ecosystem"] for e in body["exposures"]},
                         {"A3": "wren", "A1": "heron", "A4": "crane", "A2": "plain"})
        # paging with `after` runs across ecosystems in the same order
        seen, after = [], None
        while True:
            _, page = self.get("/exposures?limit=3" + ("&after=%s/%s" % after if after else ""), OPS)
            seen += [(e["deployment_id"], e["advisory_id"]) for e in page["exposures"]]
            if not page["has_more"]:
                break
            after = seen[-1]
        self.assertEqual(seen, keys)


class Slots(Base):
    def setUp(self):
        super().setUp()
        self.deps = {"d%d" % i: (3, ALL) for i in range(1, 6)}

    def setup_world(self, deps=None):
        self.srv.reset(world(deps or self.deps))

    def expose(self, eco, pkg, dep_versions, fixed="2.0", releases=("1.0", "2.0"), aid=None, sev=50):
        for v in releases:
            self.ok(self.rel(eco, pkg, v), 201)
        self.ok(self.adv(aid or "A-%s-%s" % (eco, pkg), eco, pkg, [rg(None, fixed)], sev), 201)
        for d, v in dep_versions.items():
            cur = {(p["ecosystem"], p["package"]): p["version"] for p in self.ok(self.get("/deployments/%s" % d, OPS))["deployment"]["packages"]}
            cur[(eco, pkg)] = v
            self.ok(self.run_scan(d, [(e, p, vv) for (e, p), vv in sorted(cur.items())]))

    def test_S12_one_slot_covers_every_deployment_of_a_shared_package_version(self):
        self.setup_world()
        for eco in ("wren", "heron", "crane"):
            with self.subTest(eco=eco):
                self.srv.reset(world(self.deps))
                v0, v1 = ("1.0.0", "2.0.0") if eco == "wren" else ("1.0", "2.0")
                self.expose(eco, "libz", {"d1": v0, "d2": v0, "d3": v0, "d4": v0}, fixed=v1, releases=(v0, v1))
                ups = self.asked(0, 1)
                self.assertEqual({u["deployment_id"] for u in ups}, {"d1", "d2", "d3", "d4"})
                self.assertEqual({(u["ecosystem"], u["package"], u["version"]) for u in ups}, {(eco, "libz", v1)})

    def test_S12_each_plain_upgrade_takes_its_own_slot(self):
        for slots, want in ((0, 0), (1, 1), (2, 2), (3, 3), (9, 3)):
            with self.subTest(slots=slots):
                self.srv.reset(world(self.deps))
                self.expose("plain", "libz", {"d1": "1.0.0", "d2": "1.0.0", "d3": "1.0.0"}, fixed="2.0.0", releases=("1.0.0", "2.0.0"))
                self.assertEqual(len(self.asked(0, slots)), want)

    def test_S12_same_name_in_two_ecosystems_is_two_slots(self):
        self.setup_world()
        self.expose("heron", "libz", {"d1": "1.0", "d2": "1.0"})
        self.expose("crane", "libz", {"d1": "1.0", "d2": "1.0"})
        ups = self.asked(0, 1)
        self.assertLessEqual(self.slots(ups), 1)
        self.assertEqual(len({u["ecosystem"] for u in ups}), 1)
        self.srv.reset(world(self.deps))
        self.expose("heron", "libz", {"d1": "1.0", "d2": "1.0"})
        self.expose("crane", "libz", {"d1": "1.0", "d2": "1.0"})
        ups = self.asked(0, 2)
        self.assertEqual(len(ups), 4)
        self.assertEqual(self.slots(ups), 2)

    def test_S12_one_version_that_closes_everything_is_one_slot(self):
        # both deployments are closed only by 2.1; with one slot the plan upgrades both, to 2.1
        self.setup_world()
        for v in ("1.0", "1.5", "2.0", "2.1"):
            self.ok(self.rel("heron", "libz", v), 201)
        self.ok(self.adv("A1", "heron", "libz", [rg("1.0", "2.1")]), 201)
        self.ok(self.adv("A2", "heron", "libz", [rg(None, "1.5")]), 201)
        self.ok(self.run_scan("d1", [("heron", "libz", "1.5")]))     # inside A1 only
        self.ok(self.run_scan("d2", [("heron", "libz", "1.0")]))     # inside A1 and A2
        ups = self.asked(0, 1)
        self.assertLessEqual(self.slots(ups), 1)
        self.assertEqual(sorted((u["deployment_id"], u["version"]) for u in ups), [("d1", "2.1"), ("d2", "2.1")])

    def test_S12_rule_4_slots_may_stay_unused_only_when_nothing_closes(self):
        self.setup_world()
        self.expose("heron", "libz", {"d1": "1.0", "d2": "1.0"})
        self.expose("plain", "libq", {"d3": "1.0.0"}, fixed="2.0.0", releases=("1.0.0", "2.0.0"))
        self.ok(self.rel("crane", "libn", "1.0"), 201)
        self.ok(self.adv("A-none", "crane", "libn", [rg(None, None)]), 201)          # no release closes it
        self.ok(self.run_scan("d4", [("crane", "libn", "1.0")]))
        ups = self.asked(0, 50)
        self.assertEqual({(u["deployment_id"], u["ecosystem"]) for u in ups}, {("d1", "heron"), ("d2", "heron"), ("d3", "plain")})
        self.assertEqual(self.slots(ups), 2)

    def test_S12_S17_slot_sharing_decides_which_packages_fit(self):
        self.setup_world({"d1": (3, ALL), "d2": (3, ALL), "d3": (3, ALL), "d4": (5, ALL)})
        self.expose("heron", "libz", {"d1": "1.0", "d2": "1.0"})
        self.expose("crane", "libz", {"d3": "1.0"})
        self.expose("plain", "libz", {"d4": "1.0.0"}, fixed="2.0.0", releases=("1.0.0", "2.0.0"))
        ups = self.asked(0, 2)
        self.assertEqual({u["deployment_id"] for u in ups}, {"d1", "d2", "d4"})

    def test_S17_an_exposure_needing_a_new_slot_is_passed_over_and_the_walk_goes_on(self):
        self.setup_world({"d1": (5, ALL), "d2": (4, ALL), "d3": (3, ALL), "d4": (2, ALL)})
        self.expose("plain", "libz", {"d1": "1.0.0"}, fixed="2.0.0", releases=("1.0.0", "2.0.0"), sev=80)
        self.expose("heron", "libz", {"d2": "1.0", "d4": "1.0"}, sev=80)
        self.expose("heron", "libq", {"d3": "1.0"}, fixed="3.0", releases=("1.0", "3.0"), sev=80)
        ups = self.asked(0, 2)
        self.assertEqual({u["deployment_id"] for u in ups}, {"d1", "d2", "d4"})

    def test_S17_upgrade_names_the_release_text_as_released(self):
        self.setup_world()
        for v in ("1.0", "2.0.0"):
            self.ok(self.rel("heron", "libz", v), 201)
        self.ok(self.adv("A1", "heron", "libz", [rg(None, "2.0")]), 201)
        self.ok(self.run_scan("d1", [("heron", "libz", "1.0")]))
        self.assertEqual([u["version"] for u in self.asked(0, 1)], ["2.0.0"])


class YanksFreezes(Base):
    def test_S13_a_deployment_running_a_yanked_release_is_moved_to_an_unyanked_one(self):
        self.srv.reset(world({"d1": (3, ALL)}))
        for v in ("1.0", "2.0", "2.1"):
            self.ok(self.rel("heron", "libz", v), 201)
        self.ok(self.adv("A1", "heron", "libz", [rg(None, "2.0")]), 201)
        self.ok(self.run_scan("d1", [("heron", "libz", "1.0")]))
        for v in ("1.0", "2.0"):
            self.ok(self.post("/yanks", FEED, {"ecosystem": "heron", "package": "libz", "version": v, "day": 0}))
        _, ex = self.get("/exposures", OPS)
        self.assertEqual([(e["advisory_id"], e["version"]) for e in ex["exposures"]], [("A1", "1.0")])
        ups = self.asked(0, 3)
        self.assertEqual([(u["deployment_id"], u["version"]) for u in ups], [("d1", "2.1")])
        # a scan may still report the yanked 2.0; the exposure it would close stays closed (2.0 is outside A1)
        self.ok(self.run_scan("d1", [("heron", "libz", "1.0")], day=1))

    def test_S13_yank_through_another_spelling_blocks_the_release(self):
        self.srv.reset(world({"d1": (3, ALL)}))
        for v in ("1.0", "2.0", "2.5"):
            self.ok(self.rel("heron", "libz", v), 201)
        self.ok(self.adv("A1", "heron", "libz", [rg(None, "2.0")]), 201)
        self.ok(self.run_scan("d1", [("heron", "libz", "1.0")]))
        body = self.ok(self.post("/yanks", FEED, {"ecosystem": "heron", "package": "libz", "version": "2.0.0.0", "day": 0}))
        self.assertEqual(body["yank"]["version"], "2.0")
        self.assertEqual([u["version"] for u in self.asked(0, 3)], ["2.5"])

    def test_S14_freeze_and_window_interplay(self):
        self.srv.reset(world({"d1": (3, [0]), "d2": (3, [0]), "d3": (3, [1])}))
        self.ok(self.rel(None, "libz", "1.0.0"))
        self.ok(self.rel(None, "libz", "2.0.0"))
        self.ok(self.adv("A1", None, "libz", [rg(None, "2.0.0")]), 201)
        for d in ("d1", "d2", "d3"):
            self.ok(self.run_scan(d, [("plain", "libz", "1.0.0")]))
        self.ok(self.post("/freezes", OPS, {"deployment_id": "d1", "from": 7, "until": 7, "day": 0}), 201)
        self.ok(self.post("/freezes", OPS, {"deployment_id": "d3", "from": 7, "until": 7, "day": 0}), 201)   # frozen on a day it has no window
        self.assertEqual({u["deployment_id"] for u in self.asked(7, 5)}, {"d2"})                           # day 7: window 0
        self.assertEqual({u["deployment_id"] for u in self.asked(8, 5)}, {"d3"})                           # day 8: d3 window 1, freeze over
        self.assertEqual({u["deployment_id"] for u in self.asked(14, 5)}, {"d1", "d2"})

    def test_S14_freeze_leaves_a_slot_for_a_shared_package_elsewhere(self):
        self.srv.reset(world({"d1": (5, ALL), "d2": (1, ALL), "d3": (1, ALL)}))
        for v in ("1.0.0", "2.0.0"):
            self.ok(self.rel("wren", "libz", v), 201)
        self.ok(self.adv("A1", "wren", "libz", [rg(None, "2.0.0")], 80), 201)
        for d in ("d1", "d2", "d3"):
            self.ok(self.run_scan(d, [("wren", "libz", "1.0.0")]))
        self.ok(self.post("/freezes", OPS, {"deployment_id": "d1", "from": 0, "until": 0, "day": 0}), 201)
        ups = self.asked(0, 1)
        self.assertEqual({u["deployment_id"] for u in ups}, {"d2", "d3"})


class AfterImport(unittest.TestCase):
    """S15: a stage-1 export taken over, then ecosystems are used."""
    s1 = s2 = doc = boot_error = None

    @classmethod
    def setUpClass(cls):
        try:
            cls.s1 = Stage1Server().start()
            scenario(cls.s1)
            st, cls.doc = cls.s1.request("GET", "/_test/export", timeout=10)
            assert st == 200
            cls.s2 = Server().start()
        except Exception as e:
            cls.boot_error = e

    @classmethod
    def tearDownClass(cls):
        for s in (cls.s1, cls.s2):
            if s:
                s.stop()

    def test_S15_plans_after_an_import_mix_plain_and_other_ecosystems(self):
        if self.boot_error:
            self.fail(str(self.boot_error))
        s = self.s2
        self.assertEqual(s.request("POST", "/_test/import", body=copy.deepcopy(self.doc), timeout=10)[0], 204)

        def ok(r, want=(200, 201)):
            self.assertIn(r[0], want, r)
            return r[1]
        for v in ("1.0", "2.0"):
            ok(s.request("POST", "/releases", FEED, {"ecosystem": "heron", "package": "libz", "version": v, "day": 4}, key="i-r%s" % v))
        ok(s.request("POST", "/advisories", FEED, {"advisory_id": "H1", "ecosystem": "heron", "package": "libz", "severity": 100, "likelihood": 1, "day": 4,
                                                   "ranges": [{"introduced": None, "fixed": "2.0"}]}, key="i-a"))
        for d, tok in (("d1", None), ("d3", None)):
            cur = ok(s.request("GET", "/deployments/%s" % d, OPS))["deployment"]["packages"]
            pk = [{"ecosystem": p["ecosystem"], "package": p["package"], "version": p["version"]} for p in cur]
            pk.append({"ecosystem": "heron", "package": "libz", "version": "1.0"})
            ok(s.request("POST", "/deployments/%s/scans" % d, SCANNER, {"day": 4, "packages": pk}, key="i-s" + d))
        dep = ok(s.request("GET", "/deployments/d1", OPS))["deployment"]
        self.assertEqual([(p["ecosystem"], p["package"]) for p in dep["packages"]], [("heron", "libz"), ("plain", "libq"), ("plain", "libz")])
        ex = ok(s.request("GET", "/exposures?ecosystem=heron&limit=500", OPS))["exposures"]
        self.assertEqual([(e["deployment_id"], e["advisory_id"]) for e in ex], [("d1", "H1"), ("d3", "H1")])
        plan = ok(s.request("POST", "/plans", OPS, {"day": 4, "slots": 1}, key="i-p"))["plan"]
        used = {(u["ecosystem"], u["package"], u["version"]) if u["ecosystem"] != "plain" else i for i, u in enumerate(plan["upgrades"])}
        self.assertLessEqual(len(used), 1)
        self.assertTrue(plan["upgrades"])
        for u in plan["upgrades"]:
            self.assertIn(u["ecosystem"], ("plain", "heron"))
        # day 7 is d1's window; with room for everything: both heron deployments share one slot, plain ones take their own
        plan = ok(s.request("POST", "/plans", OPS, {"day": 7, "slots": 50}, key="i-p7"))["plan"]
        her = [u for u in plan["upgrades"] if u["ecosystem"] == "heron"]
        self.assertEqual(sorted(u["deployment_id"] for u in her), ["d1", "d3"])
        self.assertEqual({u["version"] for u in her}, {"2.0"})


if __name__ == "__main__":
    unittest.main()
