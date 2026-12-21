"""H2-via tests over HTTP (stage-3 spec "Requirements" and "Top-level packages"; ledger T1-T3, T7, T10).

Every exposure carries `via`: the top-level packages (run, and required by no other run package) from which the
exposure's package can be reached by following the requirements listed by the RUN releases between RUN packages
of the same ecosystem; the package itself when it is top-level; names in package order without repeats; [] when no
top-level package reaches it. A requirement is followed whether or not its range holds.
"""
import unittest

from tests.helpers import FEED, OPS, SCANNER, T1, T2, WORLD, Server, ServerCase


def rg(i=None, f=None):
    return {"introduced": i, "fixed": f}


class ViaCase(ServerCase):
    def rel(self, pkg, ver, *reqs, eco=None, day=0):
        """reqs: package names (any version) or (package, introduced, fixed)."""
        body = {"package": pkg, "version": ver, "day": day,
                "requires": [{"package": r, "range": rg()} if isinstance(r, str) else
                             {"package": r[0], "range": rg(r[1], r[2])} for r in reqs]}
        if eco:
            body["ecosystem"] = eco
        st, resp = self.post("/releases", FEED, body)
        self.assertEqual(st, 201, resp)
        return resp

    def adv(self, aid, pkg, rngs=None, eco=None, day=0):
        body = {"advisory_id": aid, "package": pkg, "ranges": rngs or [rg(None, None)], "severity": 50, "likelihood": 10, "day": day}
        if eco:
            body["ecosystem"] = eco
        st, resp = self.post("/advisories", FEED, body)
        self.assertEqual(st, 201, resp)

    def runs(self, dep, entries, day=0):
        """entries: (package, version) or (eco, package, version)."""
        pk = []
        for e in entries:
            eco, p, v = e if len(e) == 3 else (None, e[0], e[1])
            pk.append(dict({"package": p, "version": v}, **({"ecosystem": eco} if eco else {})))
        st, resp = self.post("/deployments/%s/scans" % dep, SCANNER, {"day": day, "packages": pk})
        self.assertEqual(st, 200, resp)

    def exposures(self, query="", token=OPS):
        st, body = self.get("/exposures?limit=500" + query, token)
        self.assertEqual(st, 200, body)
        return body["exposures"]

    def via(self, dep="d1", adv_id="A1", query=""):
        for e in self.exposures(query):
            if (e["deployment_id"], e["advisory_id"]) == (dep, adv_id):
                self.assertIn("via", e)
                self.assertIsInstance(e["via"], list)
                return e["via"]
        self.fail("no exposure %s/%s" % (dep, adv_id))


class Basics(ViaCase):
    def test_T3_every_exposure_has_via(self):
        self.rel("libz", "1.0.0")
        self.adv("A1", "libz")
        self.runs("d1", [("libz", "1.0.0")])
        (e,) = self.exposures()
        self.assertEqual(e["via"], ["libz"])
        self.assertEqual(set(e), {"deployment_id", "advisory_id", "ecosystem", "package", "version", "via", "opened_day", "fix_by",
                                  "exploited", "overdue", "accepted_until"})

    def test_T3_a_top_level_package_reaches_itself(self):
        self.rel("libz", "1.0.0")
        self.rel("tool", "1.0.0")
        self.adv("A1", "tool")
        self.runs("d1", [("libz", "1.0.0"), ("tool", "1.0.0")])
        self.assertEqual(self.via(), ["tool"])

    def test_T3_a_chain_is_followed_to_its_top(self):
        self.rel("libz", "1.0.0")
        self.rel("mid", "1.0.0", "libz")
        self.rel("app", "1.0.0", "mid")
        self.adv("A1", "libz")
        self.adv("A2", "mid")
        self.adv("A3", "app")
        self.runs("d1", [("libz", "1.0.0"), ("mid", "1.0.0"), ("app", "1.0.0")])
        self.assertEqual(self.via(adv_id="A1"), ["app"])
        self.assertEqual(self.via(adv_id="A2"), ["app"])
        self.assertEqual(self.via(adv_id="A3"), ["app"])

    def test_T3_a_diamond_lists_both_tops_in_package_order(self):
        self.rel("libz", "1.0.0")
        self.rel("worker", "1.0.0", "libz")
        self.rel("api", "1.0.0", "libz")
        self.adv("A1", "libz")
        self.runs("d1", [("worker", "1.0.0"), ("libz", "1.0.0"), ("api", "1.0.0")])
        self.assertEqual(self.via(), ["api", "worker"])

    def test_T3_no_repeats_when_a_top_reaches_through_two_paths(self):
        self.rel("libz", "1.0.0")
        self.rel("a", "1.0.0", "libz")
        self.rel("b", "1.0.0", "libz")
        self.rel("top", "1.0.0", "a", "b")
        self.adv("A1", "libz")
        self.runs("d1", [("libz", "1.0.0"), ("a", "1.0.0"), ("b", "1.0.0"), ("top", "1.0.0")])
        self.assertEqual(self.via(), ["top"])

    def test_T3_via_is_sorted_as_strings_not_numbers(self):
        self.rel("libz", "1.0.0")
        for n in ("api9", "api10", "api2", "b", "a"):
            self.rel(n, "1.0.0", "libz")
        self.adv("A1", "libz")
        self.runs("d1", [("libz", "1.0.0")] + [(n, "1.0.0") for n in ("b", "api9", "a", "api2", "api10")])
        self.assertEqual(self.via(), ["a", "api10", "api2", "api9", "b"])

    def test_T3_a_requirement_is_followed_even_when_its_range_does_not_hold(self):
        self.rel("libz", "1.0.0")
        self.rel("api", "1.0.0", ("libz", "1.5.0", "2.0.0"))     # libz 1.0.0 is outside
        self.adv("A1", "libz")
        self.runs("d1", [("libz", "1.0.0"), ("api", "1.0.0")])
        self.assertEqual(self.via(), ["api"])

    def test_T3_a_requirement_whose_range_holds_not_needed_either(self):
        self.rel("libz", "1.0.0")
        self.rel("api", "1.0.0", ("libz", "1.0.0", "1.1.0"))
        self.adv("A1", "libz")
        self.runs("d1", [("libz", "1.0.0"), ("api", "1.0.0")])
        self.assertEqual(self.via(), ["api"])

    def test_T3_a_requirement_on_a_package_that_is_not_run_changes_nothing(self):
        self.rel("libz", "1.0.0")
        self.rel("app", "1.0.0", "libz", "ghost")
        self.adv("A1", "app")
        self.adv("A2", "libz")
        self.runs("d1", [("libz", "1.0.0"), ("app", "1.0.0")])
        self.assertEqual(self.via(adv_id="A1"), ["app"])
        self.assertEqual(self.via(adv_id="A2"), ["app"])

    def test_T3_the_running_release_decides_what_is_required(self):
        self.rel("libz", "1.0.0")
        self.rel("api", "1.0.0", "libz")
        self.rel("api", "2.0.0")                                   # the newer release requires nothing
        self.adv("A1", "libz")
        self.runs("d1", [("libz", "1.0.0"), ("api", "1.0.0")])
        self.assertEqual(self.via(), ["api"])
        self.runs("d2", [("libz", "1.0.0"), ("api", "2.0.0")])
        self.assertEqual(self.via("d2"), ["libz"])
        self.assertEqual(self.via("d1"), ["api"])

    def test_T3_a_requirement_is_not_followed_against_its_direction(self):
        self.rel("libz", "1.0.0")
        self.rel("api", "1.0.0", "libz")
        self.adv("A1", "api")
        self.runs("d1", [("libz", "1.0.0"), ("api", "1.0.0")])
        self.assertEqual(self.via(), ["api"])


class Cycles(ViaCase):
    def test_T3_a_cycle_with_no_top_level_entry_has_empty_via(self):
        self.rel("a", "1.0.0", "b")
        self.rel("b", "1.0.0", "a")
        self.adv("A1", "a")
        self.adv("A2", "b")
        self.runs("d1", [("a", "1.0.0"), ("b", "1.0.0")])
        self.assertEqual(self.via(adv_id="A1"), [])
        self.assertEqual(self.via(adv_id="A2"), [])

    def test_T3_a_cycle_entered_from_a_top_level_package(self):
        self.rel("a", "1.0.0", "b")
        self.rel("b", "1.0.0", "a")
        self.rel("top", "1.0.0", "a")
        self.adv("A1", "a")
        self.adv("A2", "b")
        self.runs("d1", [("a", "1.0.0"), ("b", "1.0.0"), ("top", "1.0.0")])
        self.assertEqual(self.via(adv_id="A1"), ["top"])
        self.assertEqual(self.via(adv_id="A2"), ["top"])

    def test_T3_a_longer_cycle_and_a_tail_off_it(self):
        self.rel("a", "1.0.0", "b")
        self.rel("b", "1.0.0", "c")
        self.rel("c", "1.0.0", "a", "tail")
        self.rel("tail", "1.0.0")
        self.adv("A1", "tail")
        self.adv("A2", "a")
        self.runs("d1", [(n, "1.0.0") for n in ("a", "b", "c", "tail")])
        self.assertEqual(self.via(adv_id="A1"), [])
        self.assertEqual(self.via(adv_id="A2"), [])

    def test_T3_two_tops_one_of_them_into_the_cycle(self):
        self.rel("a", "1.0.0", "b")
        self.rel("b", "1.0.0", "a")
        self.rel("x", "1.0.0", "a")
        self.rel("y", "1.0.0")
        self.adv("A1", "b")
        self.runs("d1", [("a", "1.0.0"), ("b", "1.0.0"), ("x", "1.0.0"), ("y", "1.0.0")])
        self.assertEqual(self.via(), ["x"])


class Ecosystems(ViaCase):
    def test_T3_via_is_per_ecosystem(self):
        self.rel("libz", "1.0.0", eco="wren")
        self.rel("app", "1.0.0", "libz", eco="wren")
        self.rel("libz", "1.0", eco="crane")
        self.adv("W", "libz", eco="wren")
        self.adv("C", "libz", eco="crane")
        self.runs("d1", [("wren", "libz", "1.0.0"), ("wren", "app", "1.0.0"), ("crane", "libz", "1.0")])
        self.assertEqual(self.via(adv_id="W"), ["app"])
        self.assertEqual(self.via(adv_id="C"), ["libz"])

    def test_T3_a_requirement_cannot_reach_across_ecosystems(self):
        # the crane release names `libz`, which means crane libz; wren libz is not required by it
        self.rel("libz", "1.0.0", eco="wren")
        self.rel("libz", "1.0", eco="crane")
        self.rel("app", "1.0", "libz", eco="crane")
        self.adv("W", "libz", eco="wren")
        self.adv("C", "libz", eco="crane")
        self.runs("d1", [("wren", "libz", "1.0.0"), ("crane", "libz", "1.0"), ("crane", "app", "1.0")])
        self.assertEqual(self.via(adv_id="W"), ["libz"])
        self.assertEqual(self.via(adv_id="C"), ["app"])

    def test_T3_the_running_version_is_found_by_the_same_version_rule(self):
        self.rel("libz", "1.0", eco="heron")
        self.rel("app", "2.0", "libz", eco="heron")                # released as 2.0, run as 2.0.0
        self.adv("A1", "libz", eco="heron")
        self.runs("d1", [("heron", "libz", "1.0"), ("heron", "app", "2.0.0")])
        self.assertEqual(self.via(), ["app"])
        (e,) = self.exposures()
        self.assertEqual(e["version"], "1.0")


class Reading(ViaCase):
    def setUp(self):
        super().setUp()
        self.rel("libz", "1.0.0")
        self.rel("api", "1.0.0", "libz")
        self.rel("worker", "1.0.0", "libz")
        self.adv("A1", "libz")
        for d in ("d1", "d3"):
            self.runs(d, [("libz", "1.0.0"), ("api", "1.0.0"), ("worker", "1.0.0")])
        self.runs("d2", [("libz", "1.0.0")])

    def test_T3_via_in_every_view_of_exposures(self):
        want = {"d1": ["api", "worker"], "d2": ["libz"], "d3": ["api", "worker"]}
        for query, token in (("", OPS), ("&ecosystem=plain", OPS), ("&deployment_id=d1", OPS), ("", T1), ("", T2)):
            with self.subTest(query=query, token=token):
                for e in self.exposures(query, token):
                    self.assertEqual(e["via"], want[e["deployment_id"]])
        self.assertEqual({e["deployment_id"] for e in self.exposures("", T1)}, {"d1", "d2"})
        self.assertEqual([e["deployment_id"] for e in self.exposures("&ecosystem=wren")], [])

    def test_T3_via_survives_paging(self):
        st, page = self.get("/exposures?limit=1", OPS)
        self.assertEqual(page["exposures"][0]["via"], ["api", "worker"])
        st, page = self.get("/exposures?limit=1&after=d1/A1", OPS)
        self.assertEqual((page["exposures"][0]["deployment_id"], page["exposures"][0]["via"]), ("d2", ["libz"]))

    def test_T3_via_follows_a_scan_that_changes_what_runs(self):
        self.runs("d1", [("libz", "1.0.0"), ("api", "1.0.0")], day=1)
        self.assertEqual(self.via("d1"), ["api"])
        self.runs("d1", [("libz", "1.0.0")], day=2)
        self.assertEqual(self.via("d1"), ["libz"])
        self.runs("d1", [("libz", "1.0.0"), ("worker", "1.0.0"), ("api", "1.0.0")], day=3)
        self.assertEqual(self.via("d1"), ["api", "worker"])

    def test_T3_a_scan_that_removes_the_exposed_package_closes_it(self):
        self.runs("d1", [("api", "1.0.0")], day=1)
        self.assertEqual([e["deployment_id"] for e in self.exposures()], ["d2", "d3"])

    def test_T3_a_new_release_changes_nothing_a_deployment_runs(self):
        self.rel("api", "2.0.0", day=1)
        self.assertEqual(self.via("d1"), ["api", "worker"])

    def test_T3_an_advisory_published_after_the_scan_shows_via(self):
        self.adv("A2", "api", day=1)
        self.assertEqual(self.via("d1", "A2"), ["api"])
        self.assertEqual(self.via("d3", "A2"), ["api"])

    def test_T3_via_in_exposures_of_two_advisories_on_one_deployment(self):
        self.adv("A2", "worker", day=1)
        self.assertEqual(self.via("d1", "A1"), ["api", "worker"])
        self.assertEqual(self.via("d1", "A2"), ["worker"])

    def test_T3_via_survives_a_restart(self):
        srv = Server().start()
        try:
            srv.reset()
            for step in ((("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0, "requires": []})),
                         (("/releases", FEED, {"package": "api", "version": "1.0.0", "day": 0, "requires": [{"package": "libz", "range": rg()}]})),
                         (("/advisories", FEED, {"advisory_id": "A1", "package": "libz", "ranges": [rg()], "severity": 50, "likelihood": 1, "day": 0}))):
                self.assertEqual(srv.post(step[0], step[1], step[2])[0], 201)
            self.assertEqual(srv.post("/deployments/d1/scans", SCANNER, {"day": 0, "packages": [
                {"package": "libz", "version": "1.0.0"}, {"package": "api", "version": "1.0.0"}]})[0], 200)
            before = srv.get("/exposures", OPS)
            srv.kill()
            again = Server(srv.data_dir).start()
            try:
                self.assertEqual(again.get("/exposures", OPS), before)
                self.assertEqual(before[1]["exposures"][0]["via"], ["api"])
            finally:
                again.stop()
        finally:
            srv.own_dir = True
            srv.stop()


if __name__ == "__main__":
    unittest.main()
