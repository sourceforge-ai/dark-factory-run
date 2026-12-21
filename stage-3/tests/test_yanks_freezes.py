"""Stage 2, item D (verifier): POST /yanks and POST /freezes (S13, S14), HTTP black-box.

Plans use the existing POST /plans. Run: cd stage-2 && python -m unittest tests.test_yanks_freezes
"""
import unittest

from tests.helpers import FEED, OPS, SCANNER, T1, T2, WORLD, Server, ServerCase

ANY = [{"introduced": None, "fixed": None}]


class YF(ServerCase):
    def rel(self, eco, package, version, day=0, key=None):
        body = {"package": package, "version": version, "day": day}
        if eco is not None:
            body["ecosystem"] = eco
        return self.post("/releases", FEED, body, key)

    def adv(self, aid, eco, package, fixed=None, introduced=None, severity=75, day=0):
        body = {"advisory_id": aid, "package": package, "ranges": [{"introduced": introduced, "fixed": fixed}],
                "severity": severity, "likelihood": 100, "day": day}
        if eco is not None:
            body["ecosystem"] = eco
        return self.post("/advisories", FEED, body)

    def sc(self, dep, entries, day=0, key=None):
        pk = []
        for eco, package, version in entries:
            item = {"package": package, "version": version}
            if eco is not None:
                item["ecosystem"] = eco
            pk.append(item)
        return self.post("/deployments/%s/scans" % dep, SCANNER, {"day": day, "packages": pk}, key)

    def yank(self, eco, package, version, day=0, key=None, token=FEED):
        body = {"package": package, "version": version, "day": day}
        if eco is not None:
            body["ecosystem"] = eco
        return self.post("/yanks", token, body, key)

    def freeze(self, dep, frm, until, day=0, key=None, token=OPS):
        return self.post("/freezes", token, {"deployment_id": dep, "from": frm, "until": until, "day": day}, key)

    def upgrades(self, day, slots=10):
        st, body = self.plan(day=day, slots=slots)
        self.assertEqual(st, 201, body)
        return body["plan"]["upgrades"]

    def summary_day(self):
        return self.get("/summary", OPS)[1]["day"]

    def bad(self, resp):
        self.assertErr(resp, 422, "validation_failed")

    def dep(self, dep="d1", token=OPS):
        st, body = self.get("/deployments/" + dep, token)
        self.assertEqual(st, 200, body)
        return body["deployment"]


class Yanks(YF):
    def test_S13_answer_shape_for_every_ecosystem(self):
        for eco, v in (("plain", "1.0.0"), ("wren", "1.0.0-rc.1+b"), ("heron", "2.0"), ("crane", "1:1.2-3")):
            with self.subTest(eco=eco):
                self.rel(eco, "libz", v, day=4)
                self.assertEqual(self.yank(eco, "libz", v, day=4),
                                 (200, {"yank": {"ecosystem": eco, "package": "libz", "version": v, "day": 4}}))

    def test_S13_ecosystem_defaults_to_plain(self):
        self.rel(None, "libz", "1.0.0")
        self.assertEqual(self.yank(None, "libz", "1.0.0", day=2),
                         (200, {"yank": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 2}}))

    def test_S13_answer_names_the_release_as_released(self):
        self.rel("heron", "libz", "2.0")
        self.assertEqual(self.yank("heron", "libz", "2.0.0", day=1)[1]["yank"]["version"], "2.0")
        self.rel("crane", "libq", "1.2", day=1)
        self.assertEqual(self.yank("crane", "libq", "1.2-0", day=1)[1]["yank"]["version"], "1.2")
        self.rel("wren", "libw", "3.0.0+build.9", day=1)
        self.assertEqual(self.yank("wren", "libw", "3.0.0", day=1)[1]["yank"]["version"], "3.0.0+build.9")
        self.rel("wren", "libx", "3.0.0", day=1)
        self.assertEqual(self.yank("wren", "libx", "3.0.0+other", day=1)[1]["yank"]["version"], "3.0.0")

    def test_S13_unreleased_is_409_unknown_release(self):
        self.assertErr(self.yank("heron", "libz", "2.0"), 409, "unknown_release")
        self.rel("heron", "libz", "2.0")
        self.assertErr(self.yank("heron", "libz", "2.1"), 409, "unknown_release")
        self.assertErr(self.yank("heron", "libz", "2.0rc1"), 409, "unknown_release")
        self.assertErr(self.yank("heron", "libz", "1!2.0"), 409, "unknown_release")

    def test_S13_a_release_in_another_ecosystem_is_not_this_release(self):
        self.rel("wren", "libz", "1.0.0")
        self.assertErr(self.yank("crane", "libz", "1.0.0"), 409, "unknown_release")
        self.assertErr(self.yank(None, "libz", "1.0.0"), 409, "unknown_release")
        self.assertErr(self.yank("plain", "libz", "1.0.0"), 409, "unknown_release")
        self.assertEqual(self.yank("wren", "libz", "1.0.0")[0], 200)

    def test_S13_already_yanked_409(self):
        self.rel("wren", "libz", "1.0.0")
        self.assertEqual(self.yank("wren", "libz", "1.0.0", day=1)[0], 200)
        self.assertErr(self.yank("wren", "libz", "1.0.0", day=2), 409, "already_yanked")
        self.assertErr(self.yank("wren", "libz", "1.0.0", day=2), 409, "already_yanked")

    def test_S13_already_yanked_with_the_same_version_written_differently(self):
        self.rel("heron", "libz", "2.0")
        self.assertEqual(self.yank("heron", "libz", "2.0.0")[0], 200)
        for spelling in ("2.0", "2.0.0", "2.0.0.0", "0!2.0"):
            with self.subTest(v=spelling):
                self.assertErr(self.yank("heron", "libz", spelling), 409, "already_yanked")
        self.rel("crane", "libq", "1.2")
        self.yank("crane", "libq", "1.2-0")
        self.assertErr(self.yank("crane", "libq", "1.2"), 409, "already_yanked")
        self.rel("wren", "libw", "1.0.0")
        self.yank("wren", "libw", "1.0.0+x")
        self.assertErr(self.yank("wren", "libw", "1.0.0+y"), 409, "already_yanked")

    def test_S13_one_yank_does_not_yank_neighbouring_releases(self):
        for v in ("1.0.0", "1.0.1", "1.1.0"):
            self.rel("wren", "libz", v)
        self.rel("crane", "libz", "1.0.0")
        self.assertEqual(self.yank("wren", "libz", "1.0.1")[0], 200)
        self.assertEqual(self.yank("wren", "libz", "1.0.0")[0], 200)
        self.assertEqual(self.yank("crane", "libz", "1.0.0")[0], 200)
        self.assertEqual(self.yank("wren", "libz", "1.1.0")[0], 200)

    def test_S13_only_the_feed_may_yank(self):
        self.rel("wren", "libz", "1.0.0")
        for tok in (SCANNER, OPS, T1, T2):
            self.assertErr(self.yank("wren", "libz", "1.0.0", token=tok), 403, "forbidden")
        for tok in (None, "bogus", ""):
            self.assertErr(self.srv.request("POST", "/yanks", tok, {"package": "libz", "version": "1.0.0", "day": 0}, key="k"),
                           401, "unauthenticated")
        self.assertEqual(self.yank("wren", "libz", "1.0.0")[0], 200)

    def test_S13_403_before_422_and_401_before_403(self):
        self.assertErr(self.post("/yanks", OPS, {"zzz": 1}), 403, "forbidden")
        self.assertErr(self.srv.request("POST", "/yanks", "bogus", {"zzz": 1}, key="k"), 401, "unauthenticated")

    def test_S13_validation(self):
        self.rel("heron", "libz", "2.0")
        good = {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0}
        bad_bodies = [
            {k: v for k, v in good.items() if k != "package"}, {k: v for k, v in good.items() if k != "version"},
            {k: v for k, v in good.items() if k != "day"}, dict(good, extra=1), dict(good, deployment_id="d1"),
            dict(good, package="Libz"), dict(good, package=""), dict(good, package="a" * 65), dict(good, package=5),
            dict(good, version=""), dict(good, version="2.0 "), dict(good, version="2.0rc"), dict(good, version=2.0),
            dict(good, version=None), dict(good, day=-1), dict(good, day="0"), dict(good, day=1.5), dict(good, day=True),
            dict(good, ecosystem="pip"), dict(good, ecosystem=None), dict(good, ecosystem=3), dict(good, ecosystem="Heron"),
            dict(good, version="x" * 65),
        ]
        for i, b in enumerate(bad_bodies):
            with self.subTest(i=i, body=b):
                self.bad(self.post("/yanks", FEED, b))
        for raw in (b"", b"[]", b"null", b"{", b"\"x\"", b"1"):
            with self.subTest(raw=raw):
                self.bad(self.srv.request("POST", "/yanks", FEED, raw=raw, key="kk"))
        self.assertEqual(self.summary_day(), 0)
        self.assertEqual(self.post("/yanks", FEED, good)[0], 200)            # nothing above was applied

    def test_S13_version_text_is_checked_in_the_ecosystem_of_the_yank(self):
        self.rel("plain", "libz", "1.0.0")
        self.bad(self.yank("plain", "libz", "1.0"))
        self.bad(self.yank(None, "libz", "1.0.0-rc1"))
        self.bad(self.yank("wren", "libz", "1.0"))
        self.bad(self.yank("heron", "libz", "1.0.0-rc1"))
        self.bad(self.yank("crane", "libz", "-1"))

    def test_S13_package_name_in_a_yank_is_a_name_not_a_path(self):
        self.bad(self.yank(None, "a/b", "1.0.0"))
        self.bad(self.yank(None, "A", "1.0.0"))

    def test_S13_validation_422_beats_unknown_release(self):
        self.bad(self.yank("heron", "libz", "not a version"))

    # --- idempotency (§12) ---------------------------------------------------------------
    def test_S13_key_is_required_and_a_keyless_request_applies_nothing(self):
        self.rel("wren", "libz", "1.0.0")
        body = {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0}
        self.bad(self.srv.request("POST", "/yanks", FEED, body))
        for k in ("", "a" * 201, "tab\t", "\u00e9"):
            with self.subTest(key=k):
                self.bad(self.srv.request("POST", "/yanks", FEED, body, key=k))
        self.assertEqual(self.post("/yanks", FEED, body)[0], 200)

    def test_S13_replay_returns_the_first_answer_and_yanks_once(self):
        self.rel("heron", "libz", "2.0")
        first = self.yank("heron", "libz", "2.0.0", day=3, key="Y1")
        self.assertEqual(first[0], 200)
        self.assertEqual(self.yank("heron", "libz", "2.0.0", day=3, key="Y1"), first)
        self.assertErr(self.yank("heron", "libz", "2.0.0", day=3, key="Y2"), 409, "already_yanked")

    def test_S13_replayed_refusal_is_replayed(self):
        first = self.yank("heron", "libz", "2.0", key="Y3")
        self.assertErr(first, 409, "unknown_release")
        self.rel("heron", "libz", "2.0")
        self.assertEqual(self.yank("heron", "libz", "2.0", key="Y3"), first)           # not rerun
        self.assertEqual(self.yank("heron", "libz", "2.0")[0], 200)

    def test_S13_same_key_other_body_or_path_is_reuse(self):
        self.rel("wren", "libz", "1.0.0")
        self.rel("wren", "libz", "1.1.0")
        self.assertEqual(self.yank("wren", "libz", "1.0.0", key="Y4")[0], 200)
        self.assertErr(self.yank("wren", "libz", "1.1.0", key="Y4"), 409, "idempotency_key_reuse")
        self.assertErr(self.yank("wren", "libz", "1.0.0", day=1, key="Y4"), 409, "idempotency_key_reuse")
        self.assertErr(self.rel("wren", "libz", "9.0.0", key="Y4"), 409, "idempotency_key_reuse")     # other path
        self.assertErr(self.yank("crane", "libz", "1.0.0", key="Y4"), 409, "idempotency_key_reuse")

    def test_S13_replay_is_recognised_before_stale_time(self):
        self.rel("wren", "libz", "1.0.0", day=2)
        first = self.yank("wren", "libz", "1.0.0", day=2, key="Y5")
        self.rel("wren", "libz", "9.9.9", day=30)
        self.assertEqual(self.yank("wren", "libz", "1.0.0", day=2, key="Y5"), first)

    def test_S13_keys_are_scoped_to_the_caller(self):
        self.rel("wren", "libz", "1.0.0")
        self.assertEqual(self.yank("wren", "libz", "1.0.0", key="shared")[0], 200)
        st, body = self.post("/plans", OPS, {"day": 0, "slots": 1}, key="shared")
        self.assertEqual((st, list(body)), (201, ["plan"]))

    def test_S13_keys_survive_a_token_change(self):
        self.rel("wren", "libz", "1.0.0")
        first = self.yank("wren", "libz", "1.0.0", key="Y6")
        self.assertEqual(self.post("/tokens", OPS, {"role": "feed", "token": "feed-2", "day": 0})[0], 200)
        self.assertEqual(self.srv.request("POST", "/yanks", "feed-2",
                                          {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0}, key="Y6"), first)

    # --- days (§3) -----------------------------------------------------------------------
    def test_S13_stale_time_and_nothing_changes(self):
        self.rel("wren", "libz", "1.0.0", day=10)
        self.assertErr(self.yank("wren", "libz", "1.0.0", day=9), 409, "stale_time")
        self.assertEqual(self.yank("wren", "libz", "1.0.0", day=10)[0], 200)                 # not yanked by the refusal

    def test_S13_stale_beats_the_state_errors(self):
        self.rel("wren", "libz", "1.0.0", day=10)
        self.assertErr(self.yank("wren", "libz", "9.9.9", day=5), 409, "stale_time")         # would be unknown_release
        self.yank("wren", "libz", "1.0.0", day=10)
        self.assertErr(self.yank("wren", "libz", "1.0.0", day=5), 409, "stale_time")         # would be already_yanked

    def test_S13_success_raises_the_highest_day_and_refusals_do_not(self):
        self.rel("wren", "libz", "1.0.0")
        self.assertErr(self.yank("wren", "libz", "7.0.0", day=50), 409, "unknown_release")
        self.assertEqual(self.summary_day(), 0)
        self.assertEqual(self.yank("wren", "libz", "1.0.0", day=6)[0], 200)
        self.assertEqual(self.summary_day(), 6)
        self.assertErr(self.yank("wren", "libz", "1.0.0", day=99), 409, "already_yanked")
        self.assertEqual(self.summary_day(), 6)

    # --- effect on scans and plans -------------------------------------------------------
    def closable(self, eco="wren"):
        """d3 (windows: every day) runs wren libz 1.0.0 which A1 (fixed 1.1.0) exposes; 1.1.0 and 1.2.0 released."""
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            self.assertEqual(self.rel(eco, "libz", v)[0], 201)
        self.assertEqual(self.adv("A1", eco, "libz", fixed="1.1.0")[0], 201)
        self.assertEqual(self.sc("d3", [(eco, "libz", "1.0.0")])[0], 200)

    def test_S13_a_yanked_release_is_not_a_plan_target(self):
        self.closable()
        self.assertEqual(self.upgrades(day=0, slots=3)[0]["version"] in ("1.1.0", "1.2.0"), True)
        # day 1: a fresh deployment state, so the plan for day 1 is chosen after the yank
        self.yank("wren", "libz", "1.1.0", day=1)
        ups = self.upgrades(day=1, slots=3)
        self.assertEqual([(u["deployment_id"], u["ecosystem"], u["package"], u["version"]) for u in ups],
                         [("d3", "wren", "libz", "1.2.0")])

    def test_S13_yank_of_the_only_closing_release_leaves_nothing_to_plan(self):
        for v in ("1.0.0", "1.1.0"):
            self.rel("heron", "libz", v.rsplit(".", 1)[0])
        self.adv("A1", "heron", "libz", fixed="1.1")
        self.sc("d3", [("heron", "libz", "1.0")])
        self.yank("heron", "libz", "1.1.0")                              # the same version as release "1.1"
        self.assertEqual(self.upgrades(day=0, slots=5), [])

    def test_S13_yank_applies_to_every_deployment_and_plans_use_the_other_closing_release(self):
        for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
            self.rel("crane", "libz", v)
        self.adv("A1", "crane", "libz", fixed="1.1.0")
        for d in ("d1", "d2", "d3"):
            self.sc(d, [("crane", "libz", "1.0.0")])
        self.yank("crane", "libz", "1.1.0")
        self.yank("crane", "libz", "1.2.0")
        ups = self.upgrades(day=0, slots=10)                              # d1 is in its window on day 0, d2 is not, d3 is
        self.assertEqual(sorted(u["deployment_id"] for u in ups), ["d1", "d3"])
        self.assertTrue(all(u["version"] == "1.3.0" for u in ups), ups)

    def test_S13_yank_is_per_ecosystem(self):
        for eco in ("wren", "crane"):
            for v in ("1.0.0", "1.1.0"):
                self.rel(eco, "libz", v)
            self.adv("A-" + eco, eco, "libz", fixed="1.1.0")
        self.sc("d3", [("wren", "libz", "1.0.0"), ("crane", "libz", "1.0.0")])
        self.yank("wren", "libz", "1.1.0")
        ups = self.upgrades(day=0, slots=5)
        self.assertEqual([(u["ecosystem"], u["version"]) for u in ups], [("crane", "1.1.0")])

    def test_S13_a_scan_may_still_report_a_yanked_release(self):
        self.rel("wren", "libz", "1.0.0")
        self.yank("wren", "libz", "1.0.0", day=1)
        st, body = self.sc("d1", [("wren", "libz", "1.0.0")], day=2)
        self.assertEqual(st, 200, body)
        self.assertEqual(self.dep()["packages"], [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}])

    def test_S13_a_yanked_release_that_is_running_still_counts_for_exposures(self):
        self.rel("wren", "libz", "1.0.0")
        self.adv("A1", "wren", "libz", fixed="1.1.0")
        self.yank("wren", "libz", "1.0.0")
        self.sc("d1", [("wren", "libz", "1.0.0")])
        self.assertEqual(len(self.get("/exposures", OPS)[1]["exposures"]), 1)

    def test_S13_a_yanked_release_can_still_be_a_range_bound(self):
        self.rel("wren", "libz", "1.1.0")
        self.yank("wren", "libz", "1.1.0")
        self.assertEqual(self.adv("A1", "wren", "libz", fixed="1.1.0")[0], 201)

    def test_S13_release_of_a_yanked_version_is_still_a_duplicate(self):
        self.rel("heron", "libz", "2.0")
        self.yank("heron", "libz", "2.0")
        self.assertErr(self.rel("heron", "libz", "2.0.0"), 409, "already_released")

    def test_S13_a_plan_made_before_the_yank_is_not_rewritten(self):
        self.closable()
        first = self.plan(day=0, slots=3)
        self.assertEqual(first[0], 201)
        self.assertEqual(self.yank("wren", "libz", "1.1.0", day=0)[0], 200)
        self.assertErr(self.plan(day=0, slots=3), 409, "already_planned")

    def test_S13_yank_on_the_plan_day_counts_for_that_plan(self):
        self.closable()
        self.yank("wren", "libz", "1.1.0", day=0)
        self.yank("wren", "libz", "1.2.0", day=0)
        self.assertEqual(self.upgrades(day=0, slots=3), [])

    def test_S13_yanks_persist_across_a_restart(self):
        import shutil
        import tempfile
        d = tempfile.mkdtemp(prefix="exposure-yank-")
        self.addCleanup(shutil.rmtree, d, True)
        srv = Server(d).start()
        self.addCleanup(srv.kill)
        srv.reset()
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            srv.post("/releases", FEED, {"ecosystem": "wren", "package": "libz", "version": v, "day": 0})
        srv.post("/advisories", FEED, {"advisory_id": "A1", "ecosystem": "wren", "package": "libz",
                                       "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 75, "likelihood": 1, "day": 0})
        srv.post("/deployments/d3/scans", SCANNER, {"day": 0, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]})
        first = srv.post("/yanks", FEED, {"ecosystem": "wren", "package": "libz", "version": "1.1.0", "day": 1}, key="YP")
        self.assertEqual(first[0], 200)
        srv.kill()
        srv = Server(d).start()
        self.addCleanup(srv.kill)
        self.assertEqual(srv.request("POST", "/yanks", FEED, {"ecosystem": "wren", "package": "libz", "version": "1.1.0", "day": 1}, key="YP"), first)
        st, body = srv.post("/yanks", FEED, {"ecosystem": "wren", "package": "libz", "version": "1.1.0", "day": 1})
        self.assertEqual((st, body["error"]["code"]), (409, "already_yanked"))
        st, body = srv.post("/plans", OPS, {"day": 1, "slots": 5})
        self.assertEqual([u["version"] for u in body["plan"]["upgrades"]], ["1.2.0"])

    def test_S13_yanks_survive_export_and_import(self):
        self.closable()
        self.yank("wren", "libz", "1.1.0", day=1)
        st, doc = self.srv.request("GET", "/_test/export", timeout=10)
        self.assertEqual(st, 200)
        self.srv.reset()
        self.assertEqual(self.srv.request("POST", "/_test/import", body=doc, timeout=10)[0], 204)
        self.assertErr(self.yank("wren", "libz", "1.1.0", day=1), 409, "already_yanked")
        self.assertEqual([u["version"] for u in self.upgrades(day=1, slots=3)], ["1.2.0"])


class Freezes(YF):
    def test_S14_answer_shape(self):
        self.assertEqual(self.freeze("d1", 12, 15, day=10),
                         (201, {"freeze": {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}}))

    def test_S14_who_may_freeze(self):
        self.assertEqual(self.freeze("d1", 1, 2, token=T1)[0], 201)
        self.assertEqual(self.freeze("d1", 3, 4, token=OPS)[0], 201)
        self.assertEqual(self.freeze("d3", 1, 2, token=T2)[0], 201)
        self.assertEqual(self.freeze("d3", 5, 6, token=OPS)[0], 201)
        for tok in (FEED, SCANNER):
            self.assertErr(self.freeze("d1", 1, 2, token=tok), 403, "forbidden")
        for tok in (None, "bogus", ""):
            self.assertErr(self.srv.request("POST", "/freezes", tok, {"deployment_id": "d1", "from": 1, "until": 2, "day": 0}, key="k"),
                           401, "unauthenticated")

    def test_S14_another_teams_deployment_is_404_to_a_team(self):
        self.assertErr(self.freeze("d3", 1, 2, token=T1), 404, "not_found")
        self.assertErr(self.freeze("d1", 1, 2, token=T2), 404, "not_found")
        self.assertErr(self.freeze("d2", 1, 2, token=T2), 404, "not_found")
        self.assertEqual(self.freeze("d2", 1, 2, token=T1)[0], 201)

    def test_S14_unknown_deployment_is_404(self):
        self.assertErr(self.freeze("nope", 1, 2), 404, "not_found")
        self.assertErr(self.freeze("nope", 1, 2, token=T1), 404, "not_found")
        self.assertErr(self.freeze("D1", 1, 2), 404, "not_found")                           # ids compare exactly

    def test_S14_a_refused_freeze_freezes_nothing(self):
        self.freeze("d3", 1, 2, token=T1)
        self.assertEqual(self.summary_day(), 0)
        self.assertEqual(self.freeze("d3", 1, 2, token=T2)[0], 201)

    def test_S14_from_at_least_day_and_until_at_least_from(self):
        self.assertEqual(self.freeze("d1", 10, 10, day=10)[0], 201)                         # from == day, until == from
        self.assertEqual(self.freeze("d1", 12, 40, day=10)[0], 201)
        self.bad(self.freeze("d1", 9, 12, day=10))                                           # from < day
        self.bad(self.freeze("d1", 12, 11, day=10))                                          # until < from
        self.bad(self.freeze("d1", 0, 0, day=10))
        self.assertEqual(self.summary_day(), 10)

    def test_S14_from_and_until_are_days_not_other_types(self):
        for frm, until in ((-1, 3), (1.5, 3), ("1", 3), (None, 3), (True, 3), (1, -1), (1, 3.0), (1, "3"), (1, None), (1, True),
                           ([1], 3), (1, [3]), ({}, 3)):
            with self.subTest(frm=frm, until=until):
                self.bad(self.post("/freezes", OPS, {"deployment_id": "d1", "from": frm, "until": until, "day": 0}))

    def test_S14_body_validation(self):
        good = {"deployment_id": "d1", "from": 1, "until": 2, "day": 0}
        bads = [{k: v for k, v in good.items() if k != k2} for k2 in good]
        bads += [dict(good, extra=1), dict(good, team_id="t1"), dict(good, ecosystem="plain"), dict(good, deployment_id=""),
                 dict(good, deployment_id=1), dict(good, deployment_id=None), dict(good, deployment_id="a b"), dict(good, deployment_id="x" * 65),
                 dict(good, day=-1), dict(good, day="0"), dict(good, day=0.5), dict(good, day=True), dict(good, day=None)]
        for i, b in enumerate(bads):
            with self.subTest(i=i, body=b):
                self.bad(self.post("/freezes", OPS, b))
        for raw in (b"", b"[]", b"null", b"{", b"1"):
            with self.subTest(raw=raw):
                self.bad(self.srv.request("POST", "/freezes", OPS, raw=raw, key="kk"))
        self.assertEqual(self.summary_day(), 0)
        self.assertEqual(self.post("/freezes", OPS, good)[0], 201)

    def test_S14_validation_422_beats_404_for_the_deployment_in_the_body(self):
        self.bad(self.freeze("nope", 5, 2, day=0))

    # --- idempotency and days ------------------------------------------------------------
    def test_S14_key_is_required(self):
        body = {"deployment_id": "d1", "from": 1, "until": 2, "day": 0}
        self.bad(self.srv.request("POST", "/freezes", OPS, body))
        for k in ("", "a" * 201, "\u00e9"):
            with self.subTest(key=k):
                self.bad(self.srv.request("POST", "/freezes", OPS, body, key=k))

    def test_S14_replay_returns_the_first_answer(self):
        first = self.freeze("d1", 3, 4, day=1, key="F1")
        self.assertEqual(first[0], 201)
        self.assertEqual(self.freeze("d1", 3, 4, day=1, key="F1"), first)
        self.assertEqual(self.freeze("d1", 3, 4, day=1, key="F2")[0], 201)                  # a new key: a second, equal freeze

    def test_S14_replayed_refusal(self):
        first = self.freeze("nope", 1, 2, key="F3")
        self.assertErr(first, 404, "not_found")
        self.assertEqual(self.freeze("nope", 1, 2, key="F3"), first)

    def test_S14_same_key_other_body_is_reuse(self):
        self.assertEqual(self.freeze("d1", 3, 4, key="F4")[0], 201)
        self.assertErr(self.freeze("d1", 3, 5, key="F4"), 409, "idempotency_key_reuse")
        self.assertErr(self.freeze("d2", 3, 4, key="F4"), 409, "idempotency_key_reuse")
        self.assertErr(self.freeze("d1", 3, 4, day=1, key="F4"), 409, "idempotency_key_reuse")

    def test_S14_keys_are_per_caller_not_per_token(self):
        self.assertEqual(self.freeze("d1", 1, 2, key="F5", token=T1)[0], 201)
        st, _ = self.freeze("d1", 1, 2, key="F5", token=OPS)                                 # the ops caller has its own keys
        self.assertEqual(st, 201)
        self.assertEqual(self.post("/tokens", OPS, {"team_id": "t1", "token": "t1-new", "day": 0})[0], 200)
        first = self.freeze("d2", 1, 2, key="F6", token="t1-new")
        self.assertEqual(self.freeze("d2", 1, 2, key="F6", token="t1-new"), first)

    def test_S14_stale_time(self):
        self.assertEqual(self.freeze("d1", 20, 21, day=15)[0], 201)
        self.assertErr(self.freeze("d1", 22, 23, day=14), 409, "stale_time")
        self.assertEqual(self.freeze("d1", 22, 23, day=15)[0], 201)

    def test_S14_replay_is_recognised_before_stale_time(self):
        first = self.freeze("d1", 5, 6, day=2, key="F7")
        self.release_at(30)
        self.assertEqual(self.freeze("d1", 5, 6, day=2, key="F7"), first)

    def release_at(self, day):
        self.assertEqual(self.post("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": day})[0], 201)

    def test_S14_success_raises_the_highest_day(self):
        self.assertEqual(self.freeze("d1", 9, 12, day=8)[0], 201)
        self.assertEqual(self.summary_day(), 8)

    # --- effect on plans -----------------------------------------------------------------
    def exposed(self):
        """d3 (every window) and d1 (windows 0 and 3) both run wren libz 1.0.0, exposed by A1; 1.1.0 is released."""
        for v in ("1.0.0", "1.1.0"):
            self.rel("wren", "libz", v)
        self.adv("A1", "wren", "libz", fixed="1.1.0")
        self.sc("d1", [("wren", "libz", "1.0.0")])
        self.sc("d3", [("wren", "libz", "1.0.0")])

    def test_S14_a_frozen_day_has_no_upgrade_of_that_deployment(self):
        self.exposed()
        self.freeze("d3", 1, 2)
        self.assertEqual([u["deployment_id"] for u in self.upgrades(day=1, slots=5)], [])
        self.assertEqual([u["deployment_id"] for u in self.upgrades(day=2, slots=5)], [])
        self.assertEqual(sorted(u["deployment_id"] for u in self.upgrades(day=3, slots=5)), ["d1", "d3"])     # d1's window 3

    def test_S14_the_days_around_a_freeze_are_not_frozen(self):
        self.exposed()
        self.freeze("d3", 2, 4)
        self.assertEqual([u["deployment_id"] for u in self.upgrades(day=1, slots=5)], ["d3"])

    def test_S14_from_and_until_are_both_frozen_days(self):
        for first, last in ((4, 4), (5, 7)):
            with self.subTest(first=first, last=last):
                self.srv.reset()
                self.exposed()
                self.freeze("d3", first, last)
                for d in range(first, last + 1):
                    with self.subTest(day=d):
                        self.assertEqual([u["deployment_id"] for u in self.upgrades(day=d, slots=5) if u["deployment_id"] == "d3"], [])

    def test_S14_a_freeze_of_one_deployment_leaves_the_others(self):
        self.exposed()
        self.freeze("d3", 0, 0)
        ups = self.upgrades(day=0, slots=5)
        self.assertEqual([u["deployment_id"] for u in ups], ["d1"])                           # d1's window 0 is open

    def test_S14_frozen_day_wastes_no_slot_and_rule_4_holds(self):
        self.exposed()
        self.freeze("d1", 0, 0)
        ups = self.upgrades(day=0, slots=1)
        self.assertEqual([u["deployment_id"] for u in ups], ["d3"])                           # the one slot goes to a deployment that can use it

    def test_S14_freezes_do_not_open_windows(self):
        self.exposed()
        self.freeze("d1", 1, 1)
        self.freeze("d1", 4, 4)
        self.assertEqual([u["deployment_id"] for u in self.upgrades(day=1, slots=5) if u["deployment_id"] == "d1"], [])
        self.assertEqual([u["deployment_id"] for u in self.upgrades(day=2, slots=5) if u["deployment_id"] == "d1"], [])   # not a window anyway

    def test_S14_several_freezes_union_and_gaps(self):
        self.exposed()
        self.freeze("d3", 1, 1)
        self.freeze("d3", 3, 3)
        self.freeze("d3", 1, 2, day=0)              # overlaps the first
        got = [d for d in (1, 2, 3, 4) if [u for u in self.upgrades(day=d, slots=5) if u["deployment_id"] == "d3"]]
        self.assertEqual(got, [4])

    def test_S14_a_freeze_is_per_deployment_not_per_team(self):
        self.exposed()
        self.freeze("d2", 0, 6, token=T1)             # d2 belongs to the same team as d1
        self.assertEqual(sorted(u["deployment_id"] for u in self.upgrades(day=0, slots=5)), ["d1", "d3"])

    def test_S14_freezes_set_by_team_and_by_ops_both_count(self):
        self.exposed()
        self.freeze("d3", 0, 0, token=T2)
        self.freeze("d1", 0, 0, token=OPS)
        self.assertEqual(self.upgrades(day=0, slots=5), [])

    def test_S14_a_future_freeze_does_not_stop_todays_plan(self):
        self.exposed()
        self.freeze("d3", 5, 9, day=0)
        self.assertEqual(sorted(u["deployment_id"] for u in self.upgrades(day=0, slots=5)), ["d1", "d3"])

    def test_S14_a_freeze_set_after_a_plan_does_not_change_that_plan(self):
        self.exposed()
        self.assertEqual(self.plan(day=0, slots=5)[0], 201)
        self.freeze("d3", 0, 0, day=0)
        self.assertErr(self.plan(day=0, slots=5), 409, "already_planned")

    def test_S14_a_freeze_does_not_close_or_open_exposures(self):
        self.exposed()
        before = self.get("/exposures", OPS)[1]
        self.freeze("d3", 0, 100)
        self.assertEqual(self.get("/exposures", OPS)[1], before)
        self.assertEqual(self.get("/summary", OPS)[1]["open_exposures"], 2)

    def test_S14_a_change_of_windows_does_not_lift_a_freeze(self):
        self.exposed()
        self.freeze("d1", 3, 3)
        self.post("/deployments/d1/changes", OPS, {"day": 1, "windows": [3]})
        self.assertEqual([u for u in self.upgrades(day=3, slots=5) if u["deployment_id"] == "d1"], [])

    def test_S14_scans_may_still_arrive_for_a_frozen_deployment(self):
        self.exposed()
        self.freeze("d3", 0, 5)
        self.assertEqual(self.sc("d3", [("wren", "libz", "1.1.0")], day=1)[0], 200)
        self.assertEqual(self.get("/summary", OPS)[1]["open_exposures"], 1)

    def test_S14_a_frozen_deployment_is_still_planned_for_other_packages_only_after_the_freeze(self):
        for v in ("1.0.0", "1.1.0"):
            self.rel("crane", "libq", v)
        self.adv("A2", "crane", "libq", fixed="1.1.0")
        self.sc("d3", [("crane", "libq", "1.0.0")])
        self.freeze("d3", 0, 1)
        self.assertEqual(self.upgrades(day=0, slots=5), [])
        self.assertEqual(self.upgrades(day=1, slots=5), [])
        ups = self.upgrades(day=2, slots=5)
        self.assertEqual([(u["deployment_id"], u["ecosystem"], u["package"]) for u in ups], [("d3", "crane", "libq")])

    def test_S14_freezes_persist_across_a_restart(self):
        import shutil
        import tempfile
        d = tempfile.mkdtemp(prefix="exposure-freeze-")
        self.addCleanup(shutil.rmtree, d, True)
        srv = Server(d).start()
        self.addCleanup(srv.kill)
        srv.reset()
        for v in ("1.0.0", "1.1.0"):
            srv.post("/releases", FEED, {"package": "libz", "version": v, "day": 0})
        srv.post("/advisories", FEED, {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                                       "severity": 75, "likelihood": 1, "day": 0})
        srv.post("/deployments/d3/scans", SCANNER, {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]})
        first = srv.post("/freezes", OPS, {"deployment_id": "d3", "from": 1, "until": 2, "day": 0}, key="FP")
        self.assertEqual(first[0], 201)
        srv.kill()
        srv = Server(d).start()
        self.addCleanup(srv.kill)
        self.assertEqual(srv.request("POST", "/freezes", OPS, {"deployment_id": "d3", "from": 1, "until": 2, "day": 0}, key="FP"), first)
        self.assertEqual(srv.post("/plans", OPS, {"day": 1, "slots": 5})[1]["plan"]["upgrades"], [])
        self.assertEqual(srv.post("/plans", OPS, {"day": 2, "slots": 5})[1]["plan"]["upgrades"], [])
        ups = srv.post("/plans", OPS, {"day": 3, "slots": 5})[1]["plan"]["upgrades"]
        self.assertEqual([u["deployment_id"] for u in ups], ["d3"])

    def test_S14_freezes_survive_export_and_import(self):
        self.exposed()
        self.freeze("d3", 1, 2)
        st, doc = self.srv.request("GET", "/_test/export", timeout=10)
        self.assertEqual(st, 200)
        self.srv.reset()
        self.assertEqual(self.srv.request("POST", "/_test/import", body=doc, timeout=10)[0], 204)
        self.assertEqual([u for u in self.upgrades(day=1, slots=5) if u["deployment_id"] == "d3"], [])
        self.assertEqual([u["deployment_id"] for u in self.upgrades(day=4, slots=5)], ["d3"])

    def test_S14_a_reset_clears_yanks_and_freezes(self):
        self.exposed()
        self.freeze("d3", 0, 100)
        self.yank_noop()
        self.srv.reset()
        self.exposed()
        self.assertEqual(sorted(u["deployment_id"] for u in self.upgrades(day=0, slots=5)), ["d1", "d3"])

    def yank_noop(self):
        self.assertEqual(self.post("/yanks", FEED, {"ecosystem": "wren", "package": "libz", "version": "1.1.0", "day": 0})[0], 200)

    def test_S14_freeze_and_yank_keys_do_not_collide_across_paths(self):
        self.exposed()
        self.assertEqual(self.freeze("d1", 1, 2, key="KK")[0], 201)
        # the feed and ops are different callers: the same key text is not a repeat across them
        self.assertEqual(self.post("/yanks", FEED, {"ecosystem": "wren", "package": "libz", "version": "1.1.0", "day": 0}, key="KK")[0], 200)


if __name__ == "__main__":
    unittest.main()
