"""Closing sweep: requirements no earlier test asked (see notes/stage-1/coverage.md for the R-ID map).

Black-box over HTTP, same helpers as the other suites. Names carry the ledger R-IDs of run 3.
"""
import json
import threading
import time
import unittest

from tests.helpers import FEED, OPS, SCANNER, T1, T2, WORLD, Server, ServerCase
from tests.test_http_plans import DomainCase


def xp(dep, adv, pkg, ver, opened, fix_by, exploited=False, overdue=False):
    return {"deployment_id": dep, "advisory_id": adv, "ecosystem": "plain", "package": pkg, "version": ver, "via": [pkg],
            "opened_day": opened, "fix_by": fix_by, "exploited": exploited, "overdue": overdue,
            "accepted_until": None}


class FixByNeverMoves(DomainCase):
    """R5: the fix-by day is set when the exposure opens and never changes."""

    def test_R5_windows_only_change_does_not_move_fix_by(self):
        self.seed()
        before = self.exp_list()
        self.assertEqual(self.post("/deployments/d1/changes", OPS, {"day": 3, "windows": [2, 5]})[0], 200)
        self.assertEqual(self.exp_list(), before)

    def test_R5_criticality_change_does_not_move_fix_by_or_opened_day(self):
        self.seed()
        self.post("/deployments/d1/changes", OPS, {"day": 3, "criticality": 1})
        self.assertEqual(self.exp_list(), [xp("d1", "A1", "libz", "1.0.0", 0, 30)])

    def test_R5_exploited_flag_does_not_move_fix_by(self):
        self.seed()
        self.post("/advisories/A1/exploited", FEED, {"day": 4})
        e = self.exp_list()[0]
        self.assertEqual((e["opened_day"], e["fix_by"], e["exploited"]), (0, 30, True))

    def test_R5_rescans_keep_the_same_exposure(self):
        self.seed()
        self.release(version="1.1.0", day=1)
        self.scan(packages=(("libz", "1.0.0"),), day=5)
        self.scan(packages=(("libz", "1.1.0"),), day=9)           # still inside [1.0.0, 1.2.0)
        self.assertEqual(self.exp_list(), [xp("d1", "A1", "libz", "1.1.0", 0, 30)])

    def test_R5_reopened_exposure_gets_a_new_fix_by(self):
        self.seed()
        self.scan(packages=(("libz", "1.2.0"),), day=5)
        self.scan(packages=(("libz", "1.0.0"),), day=50)
        self.assertEqual(self.exp_list(), [xp("d1", "A1", "libz", "1.0.0", 50, 80)])


class Overdue(DomainCase):
    def test_R29_overdue_only_when_day_exceeds_fix_by(self):
        self.seed()                                  # fix_by 30
        for day, overdue, n in ((29, False, 0), (30, False, 0), (31, True, 1)):
            self.release(package="pad%d" % day, day=day)
            e = self.exp_list()[0]
            self.assertEqual(e["overdue"], overdue, day)
            self.assertEqual(self.summary()["overdue"], n, day)

    def test_R29_overdue_flag_follows_highest_day_not_scan_day(self):
        self.seed()
        self.release(package="late", day=40)
        self.scan(packages=(("libz", "1.0.0"),), day=40)           # same exposure, still overdue
        e = self.exp_list()[0]
        self.assertEqual((e["opened_day"], e["overdue"]), (0, True))


class Weights(DomainCase):
    def test_R34_weight_uses_criticality_of_the_day(self):
        self.seed()                                  # crit 3 x sev 75
        self.assertEqual(self.summary()["risk"], 225)
        self.post("/deployments/d1/changes", OPS, {"day": 5, "criticality": 5})
        self.assertEqual(self.summary(), {"day": 5, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 375})
        self.post("/deployments/d1/changes", OPS, {"day": 6, "criticality": 1})
        self.assertEqual(self.summary()["risk"], 75)

    def test_R34_change_while_overdue_and_exploited_multiplies_all_factors(self):
        self.seed()
        self.post("/advisories/A1/exploited", FEED, {"day": 2})
        self.post("/deployments/d1/changes", OPS, {"day": 35, "criticality": 2})
        self.assertEqual(self.summary(), {"day": 35, "open_exposures": 1, "overdue": 1, "exploited_open": 1, "risk": 2 * 75 * 10 * 5})

    def test_R34_windows_change_does_not_alter_risk(self):
        self.seed()
        self.post("/deployments/d1/changes", OPS, {"day": 2, "windows": [4]})
        self.assertEqual(self.summary()["risk"], 225)

    def test_R35_summary_counts_only_open_and_exploited_open(self):
        self.seed()
        self.advisory(aid="A2", ranges=[{"introduced": None, "fixed": None}], severity=10)
        self.post("/advisories/A2/exploited", FEED, {"day": 1})
        s = self.summary()
        self.assertEqual((s["open_exposures"], s["exploited_open"]), (2, 1))
        self.assertEqual(s["risk"], 3 * 75 + 3 * 10 * 10)
        self.scan(packages=(("libz", "1.2.0"),), day=2)            # A1 closes, A2 (all versions) stays
        s = self.summary()
        self.assertEqual((s["open_exposures"], s["exploited_open"], s["risk"]), (1, 1, 300))


class Paging(DomainCase):
    def setUp(self):
        super().setUp()
        self.release()
        for i in range(5):
            self.advisory(aid="A%d" % i)
        for d in ("d1", "d2"):
            self.scan(dep=d)                                     # 10 exposures

    def keys(self, body):
        return [(e["deployment_id"], e["advisory_id"]) for e in body["exposures"]]

    def test_R31_walk_with_limit_one_visits_everything_once(self):
        seen, after = [], None
        for _ in range(11):
            body = self.exps(OPS, "?limit=1" + ("&after=" + after if after else ""))
            seen += self.keys(body)
            if not body["has_more"]:
                break
            after = "%s/%s" % seen[-1]
        self.assertEqual(len(seen), 10)
        self.assertEqual(seen, sorted(seen))
        self.assertEqual(len(set(seen)), 10)

    def test_R31_limit_equal_to_remaining_has_no_more(self):
        self.assertEqual(self.exps(OPS, "?limit=10")["has_more"], False)
        self.assertEqual(self.exps(OPS, "?limit=9")["has_more"], True)
        body = self.exps(OPS, "?limit=5&after=d1/A4")
        self.assertEqual((len(body["exposures"]), body["has_more"]), (5, False))
        body = self.exps(OPS, "?limit=4&after=d1/A4")
        self.assertEqual((len(body["exposures"]), body["has_more"]), (4, True))

    def test_R31_after_the_last_exposure_is_empty(self):
        self.assertEqual(self.exps(OPS, "?after=d2/A4"), {"exposures": [], "has_more": False})
        self.assertEqual(self.exps(OPS, "?after=zzz/zzz"), {"exposures": [], "has_more": False})

    def test_R31_deployment_filter_combines_with_paging(self):
        body = self.exps(OPS, "?deployment_id=d2&limit=2&after=d2/A1")
        self.assertEqual(self.keys(body), [("d2", "A2"), ("d2", "A3")])
        self.assertTrue(body["has_more"])
        body = self.exps(OPS, "?deployment_id=d1&after=d2/A0")      # filter wins: nothing of d1 sorts after d2/A0
        self.assertEqual(body["exposures"], [])

    def test_R31_limit_boundaries(self):
        self.assertEqual(len(self.exps(OPS, "?limit=1")["exposures"]), 1)
        self.assertEqual(len(self.exps(OPS, "?limit=500")["exposures"]), 10)
        for q in ("?limit=0", "?limit=501", "?limit=-5", "?limit=x", "?limit=1&limit=2x"):
            self.assertErr(self.get("/exposures" + q, OPS), 422, "validation_failed")

    def test_R44_unknown_query_parameter_even_for_team(self):
        self.assertErr(self.get("/exposures?page=2", OPS), 422, "validation_failed")
        self.assertErr(self.get("/exposures?page=2", T1), 422, "validation_failed")


class RetryScope(DomainCase):
    def test_R37_keys_survive_team_and_scanner_token_changes(self):
        self.release()
        first = self.scan(key="SC")
        self.assertEqual(self.post("/tokens", OPS, {"role": "scanner", "token": "scan-2", "day": 0})[0], 200)
        st, body = self.srv.request("POST", "/deployments/d1/scans", "scan-2",
                                    {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}, key="SC")
        self.assertEqual((st, body), first)
        self.assertErr(self.srv.request("POST", "/deployments/d1/scans", "scan-2", {"day": 0, "packages": []}, key="SC"),
                       409, "idempotency_key_reuse")

    def test_R37_ops_keys_survive_a_token_change_of_other_callers(self):
        first = self.plan(day=1, slots=1, key="OPS1")
        self.post("/tokens", OPS, {"team_id": "t1", "token": "t1-new", "day": 1})
        self.assertEqual(self.plan(day=1, slots=1, key="OPS1"), first)

    def test_R37_replay_returns_first_response_not_current_state(self):
        self.seed()
        first = self.scan(packages=(("libz", "1.0.0"),), day=1, key="SC1")
        self.scan(packages=(), day=2)
        self.assertEqual(self.scan(packages=(("libz", "1.0.0"),), day=1, key="SC1"), first)    # day 1 < 2: still the replay
        self.assertEqual(self.dep()["packages"], [])                                               # and nothing re-applied
        change = self.post("/deployments/d1/changes", OPS, {"day": 3, "criticality": 4}, key="CH")
        self.post("/deployments/d1/changes", OPS, {"day": 4, "criticality": 2})
        self.assertEqual(self.post("/deployments/d1/changes", OPS, {"day": 3, "criticality": 4}, key="CH"), change)
        self.assertEqual(self.dep()["criticality"], 2)

    def test_R37_replay_beats_stale_time_for_every_endpoint(self):
        self.release(version="1.0.0", key="r")
        a = self.advisory()
        self.post("/advisories/A1/exploited", FEED, {"day": 1}, key="e")
        s = self.scan(day=1, key="s")
        c = self.post("/deployments/d1/changes", OPS, {"day": 1, "criticality": 4}, key="c")
        t = self.post("/tokens", OPS, {"team_id": "t1", "token": "n1", "day": 1}, key="t")
        p = self.plan(day=1, slots=1, key="p")
        self.release(package="bump", day=30)
        self.assertEqual(self.release(version="1.0.0", key="r"), (201, {"release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0, "requires": []}}))
        self.assertEqual(self.post("/advisories/A1/exploited", FEED, {"day": 1}, key="e")[0], 200)
        self.assertEqual(self.scan(day=1, key="s"), s)
        self.assertEqual(self.post("/deployments/d1/changes", OPS, {"day": 1, "criticality": 4}, key="c"), c)
        self.assertEqual(self.post("/tokens", OPS, {"team_id": "t1", "token": "n1", "day": 1}, key="t"), t)
        self.assertEqual(self.plan(day=1, slots=1, key="p"), p)
        self.assertEqual(self.advisory.__name__, "advisory")      # keep linter quiet about unused `a`
        self.assertEqual(a[0], 201)
        # a fresh key at that old day is stale
        self.assertErr(self.scan(day=1, key="new"), 409, "stale_time")

    def test_R37_key_body_equality_ignores_key_order(self):
        body = {"package": "libz", "version": "1.0.0", "day": 0}
        first = self.srv.request("POST", "/releases", FEED, body, key="ORD")
        again = self.srv.request("POST", "/releases", FEED, raw=b'{"day": 0, "version": "1.0.0", "package": "libz"}', key="ORD")
        self.assertEqual(first[0], 201)
        self.assertEqual(again, first)


class ResetClearsHistory(DomainCase):
    def test_R46_reset_clears_plans_and_token_history(self):
        self.assertEqual(self.plan(day=3, slots=1)[0], 201)
        self.assertEqual(self.post("/tokens", OPS, {"role": "feed", "token": "old-feed-hist", "day": 3})[0], 200)
        self.post("/tokens", OPS, {"role": "feed", "token": "feed-2", "day": 3})
        self.srv.reset()
        self.assertEqual(self.plan(day=3, slots=1)[0], 201)                 # no leftover plan for day 3
        self.assertEqual(self.post("/tokens", OPS, {"role": "feed", "token": "old-feed-hist", "day": 3})[0], 200)   # history gone
        self.assertEqual(self.get("/summary", OPS)[1]["day"], 3)

    def test_R46_reset_to_a_world_with_new_tokens_forgets_old_ones(self):
        w = json.loads(json.dumps(WORLD))
        w["feed_token"] = "other-feed"
        self.srv.reset(w)
        self.assertEqual(self.release()[0], 401)
        self.assertEqual(self.post("/releases", "other-feed", {"package": "libz", "version": "1.0.0", "day": 0})[0], 201)


class PlansAcrossDays(DomainCase):
    def test_R3_plan_then_scan_then_next_plan_only_for_what_remains(self):
        self.release(version="1.0.0")
        self.release(version="1.2.0")
        self.advisory()
        for d in ("d1", "d3"):
            self.scan(dep=d)
        first = self.plan(day=7, slots=1)[1]["plan"]["upgrades"]
        self.assertEqual(len(first), 1)
        done = first[0]
        self.scan(dep=done["deployment_id"], packages=(("libz", done["version"]),), day=7)
        second = self.plan(day=14, slots=5)[1]["plan"]["upgrades"]
        self.assertEqual([u["deployment_id"] for u in second], [({"d1", "d3"} - {done["deployment_id"]}).pop()])

    def test_R32_plan_day_uses_windows_changed_at_that_day(self):
        self.seed()
        self.post("/deployments/d1/changes", OPS, {"day": 10, "windows": [3]})       # 10 % 7 == 3 -> a window from day 10 on
        self.assertEqual(len(self.plan(day=10, slots=5)[1]["plan"]["upgrades"]), 1)

    def test_R32_plan_for_day_zero_and_big_day(self):
        self.seed()
        self.assertEqual(len(self.plan(day=0, slots=5)[1]["plan"]["upgrades"]), 1)
        self.assertEqual(self.plan(day=10 ** 9, slots=0)[0], 201)

    def test_R3_plan_never_touches_deployments_in_other_teams_windows_only(self):
        self.seed()                                   # d1 windows [0, 3]
        self.scan(dep="d2")                           # d2 windows [1]
        self.assertEqual({u["deployment_id"] for u in self.plan(day=1, slots=9)[1]["plan"]["upgrades"]}, {"d2"})


class CheckOrder(DomainCase):
    def test_R18_stale_beats_state_errors_everywhere(self):
        self.seed()
        self.release(package="bump", day=20)
        self.assertErr(self.release(day=5), 409, "stale_time")                          # would be already_released
        self.assertErr(self.advisory(day=5), 409, "stale_time")                         # would be already_exists
        self.assertErr(self.post("/advisories/A1/exploited", FEED, {"day": 5}), 409, "stale_time")
        self.assertErr(self.post("/advisories/NOPE/exploited", FEED, {"day": 5}), 404, "not_found")   # path 404 first
        self.assertErr(self.scan(packages=(("zz", "9.9.9"),), day=5), 409, "stale_time")      # would be unknown_release
        self.assertErr(self.post("/tokens", OPS, {"team_id": "t1", "token": T2, "day": 5}), 409, "stale_time")
        self.assertErr(self.plan(day=5, slots=1), 409, "stale_time")

    def test_R18_body_422_beats_stale_and_403_beats_everything(self):
        self.release(day=20)
        self.assertErr(self.post("/releases", FEED, {"package": "libz", "version": "x", "day": 5}), 422, "validation_failed")
        self.assertErr(self.post("/releases", SCANNER, {"package": "libz", "version": "x", "day": 5}), 403, "forbidden")
        self.assertErr(self.srv.request("POST", "/releases", FEED, {"package": "libz", "version": "2.0.0", "day": 25}), 422, "validation_failed")   # no key

    def test_R43_refusals_never_raise_the_day(self):
        self.seed()
        self.assertErr(self.scan(packages=(("zz", "1.0.0"),), day=9), 409, "unknown_release")
        self.assertErr(self.release(day=9), 409, "already_released")
        self.assertErr(self.advisory(day=9), 409, "already_exists")
        self.assertErr(self.post("/advisories/NOPE/exploited", FEED, {"day": 9}), 404, "not_found")
        self.assertEqual(self.summary()["day"], 0)
        self.assertEqual(self.release(package="ok", day=1)[0], 201)

    def test_R43_unknown_release_scan_is_atomic(self):
        self.seed()
        before = self.dep()
        self.assertErr(self.scan(packages=(("libz", "1.2.0"), ("zz", "1.0.0")), day=3), 409, "unknown_release")
        self.assertEqual(self.dep(), before)
        self.assertEqual(len(self.exp_list()), 1)


class Concurrency(DomainCase):
    def parallel(self, fns):
        out = [None] * len(fns)

        def w(i):
            try:
                out[i] = fns[i]()
            except Exception as e:      # noqa
                out[i] = ("exc", repr(e))
        ts = [threading.Thread(target=w, args=(i,)) for i in range(len(fns))]
        for t in ts:
            t.start()
        for t in ts:
            t.join(20)
        return out

    def test_R45_concurrent_scans_and_readers_see_consistent_states(self):
        self.release()
        self.release(version="1.2.0")
        self.advisory()

        def scan(i):
            v = "1.0.0" if i % 2 == 0 else "1.2.0"
            return lambda: self.scan(packages=(("libz", v),), day=0)

        def read():
            st, body = self.get("/exposures", OPS)
            return st, body["exposures"] if st == 200 else body
        out = self.parallel([scan(i) if i % 3 else read for i in range(45)])
        for r in out:
            self.assertEqual(r[0], 200, r)
            if isinstance(r[1], list):
                self.assertLessEqual(len(r[1]), 1)
        final = self.dep()["packages"][0]["version"]
        self.assertEqual(len(self.exp_list()), 1 if final == "1.0.0" else 0)
        self.assertEqual(self.summary()["open_exposures"], len(self.exp_list()))

    def test_R45_fifty_concurrent_same_key_scans_one_effect(self):
        self.release()
        out = self.parallel([lambda: self.scan(key="SAME")] * 50)
        self.assertEqual(len({json.dumps(o, sort_keys=True) for o in out}), 1)
        self.assertEqual(out[0][0], 200)

    def test_R45_concurrent_exploited_flags_one_wins(self):
        self.advisory()
        out = self.parallel([lambda: self.post("/advisories/A1/exploited", FEED, {"day": 1})] * 30)
        self.assertEqual(sorted(o[0] for o in out), [200] + [409] * 29)
        self.assertEqual(self.get("/advisories/A1", OPS)[1]["advisory"]["exploited_day"], 1)


class TamperedImport(DomainCase):
    def test_R39_tampered_documents_are_refused_and_state_survives(self):
        self.seed()
        self.plan(day=2, slots=1, key="PK")
        st, doc = self.srv.request("GET", "/_test/export", timeout=10)
        self.assertEqual(st, 200)
        text = json.dumps(doc)
        tampered = [json.loads(text.replace('"libz"', '"libx"', 1)), json.loads(text.replace("1.0.0", "1.0.1", 1)),
                    json.loads(text.replace(": 0", ": 1", 1))]
        before = (self.dep(), self.exp_list(), self.summary())
        for i, d in enumerate(tampered):
            with self.subTest(i=i):
                self.assertErr(self.srv.request("POST", "/_test/import", body=d, timeout=10), 422, "validation_failed")
        self.assertEqual((self.dep(), self.exp_list(), self.summary()), before)
        self.assertEqual(self.srv.request("POST", "/_test/import", body=doc, timeout=10)[0], 204)
        self.assertEqual((self.dep(), self.exp_list(), self.summary()), before)
        self.assertEqual(self.plan(day=2, slots=1, key="PK")[0], 201)                      # replay survived the import


class Misc(DomainCase):
    def test_R42_authorization_header_forms(self):
        for h in ({"Authorization": "bearer " + OPS}, {"Authorization": "Bearer"}, {"Authorization": "Bearer  " + OPS + " x"},
                  {"Authorization": "Token " + OPS}):
            with self.subTest(h=h):
                st, _ = self.srv.request("GET", "/summary", headers=h)
                self.assertEqual(st, 401)
        self.assertEqual(self.srv.request("GET", "/summary", headers={"Authorization": "Bearer " + OPS})[0], 200)

    def test_R41_test_endpoints_need_no_token_and_health_neither(self):
        self.assertEqual(self.srv.request("GET", "/_test/export", timeout=10)[0], 200)
        self.assertEqual(self.srv.request("GET", "/health")[0], 200)

    def test_R48_string_ordering_of_ids_in_listings(self):
        self.release()
        for aid in ("A10", "A2", "a1", "A1", "B"):
            self.advisory(aid=aid)
        self.scan(dep="d1")
        self.assertEqual([e["advisory_id"] for e in self.exp_list()], ["A1", "A10", "A2", "B", "a1"])

    def test_R15_package_order_in_deployment_is_plain_string_order(self):
        for p in ("b", "a1", "a", "a-1", "0"):
            self.release(package=p)
        self.scan(packages=[(p, "1.0.0") for p in ("b", "a1", "a", "a-1", "0")])
        self.assertEqual([p["package"] for p in self.dep()["packages"]], ["0", "a", "a-1", "a1", "b"])

    def test_R22_ops_token_cannot_be_replaced_and_team_token_roles(self):
        self.assertErr(self.post("/tokens", OPS, {"role": "ops", "token": "x1", "day": 0}), 422, "validation_failed")
        self.assertEqual(self.post("/tokens", OPS, {"team_id": "t2", "token": "t2-new", "day": 0})[0], 200)
        self.assertEqual(self.get("/deployments/d3", "t2-new")[0], 200)
        self.assertEqual(self.get("/deployments/d3", T2)[0], 401)
        self.assertErr(self.get("/deployments/d1", "t2-new"), 404, "not_found")


class Volume(unittest.TestCase):
    """R8: a loaded service stays under the per-request limit. Smaller than the full run in test_http_load (not on main):
    10 teams, 150 deployments, 50 packages, 1500 releases, 300 advisories, 30 packages per deployment."""
    srv = None
    boot_error = None

    @classmethod
    def setUpClass(cls):
        import random
        from concurrent.futures import ThreadPoolExecutor
        try:
            cls.srv = Server().start()
            teams = ["t%02d" % i for i in range(10)]
            deps = ["d%03d" % i for i in range(150)]
            cls.srv.reset({"teams": [{"team_id": t, "token": "tok-" + t} for t in teams],
                           "deployments": [{"deployment_id": d, "team_id": teams[i % 10], "criticality": 1 + i % 5, "windows": list(range(7))}
                                           for i, d in enumerate(deps)],
                           "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS})
            rnd = random.Random(9)
            pkgs = ["p%03d" % i for i in range(50)]
            versions = ["%d.%d.0" % (m, n) for m in (1, 2, 3) for n in range(10)]
            n = [0]

            def post(path, tok, body):
                n[0] += 1
                key = "v-%d" % n[0]
                return lambda: cls.srv.request("POST", path, tok, body, key=key, timeout=30)
            for batch in (
                [post("/releases", FEED, {"package": p, "version": v, "day": 0}) for p in pkgs for v in versions],
                [post("/deployments/%s/scans" % d, SCANNER, {"day": 0, "packages": [{"package": p, "version": "1.%d.0" % rnd.randint(0, 9)}
                                                                                  for p in sorted(rnd.sample(pkgs, 30))]}) for d in deps],
                [post("/advisories", FEED, {"advisory_id": "A%03d" % i, "package": rnd.choice(pkgs), "severity": rnd.randint(0, 100),
                                            "likelihood": 1, "day": 0, "ranges": [{"introduced": None, "fixed": "1.%d.0" % rnd.randint(1, 9)}]})
                 for i in range(300)],
            ):
                with ThreadPoolExecutor(20) as ex:
                    res = list(ex.map(lambda f: f(), batch))
                assert all(r[0] in (200, 201) for r in res), [r for r in res if r[0] not in (200, 201)][:2]
        except Exception as e:
            cls.boot_error = e

    @classmethod
    def tearDownClass(cls):
        if cls.srv:
            cls.srv.stop()

    def setUp(self):
        if self.boot_error:
            self.fail("could not load: %r" % (self.boot_error,))

    def timed(self, method, path, tok, body=None, key=None):
        t0 = time.time()
        st, resp = self.srv.request(method, path, tok, body, key=key, timeout=15)
        self.assertIn(st, (200, 201), (path, st, resp))
        self.assertLess(time.time() - t0, 1.0, "%s %s too slow" % (method, path))
        return resp

    def test_R8_requests_under_one_second_at_volume(self):
        self.assertEqual(len(self.timed("GET", "/exposures?limit=500", OPS)["exposures"]), 500)
        self.timed("GET", "/summary", OPS)
        self.timed("GET", "/exposures?limit=500&after=d100/A000", "tok-t03")
        plan = self.timed("POST", "/plans", OPS, {"day": 7, "slots": 1000}, key="plan-7")
        self.assertGreater(len(plan["plan"]["upgrades"]), 100)

    def test_R8_fifty_concurrent_requests_each_under_one_second(self):
        res = [None] * 50

        def work(i):
            t0 = time.time()
            if i % 2:
                r = self.srv.request("GET", "/exposures?limit=500", OPS, timeout=15)
            else:
                r = self.srv.request("GET", "/summary", OPS, timeout=15)
            res[i] = (r[0], time.time() - t0)
        ts = [threading.Thread(target=work, args=(i,)) for i in range(50)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(30)
        for i, r in enumerate(res):
            self.assertEqual(r[0], 200, i)
            self.assertLess(r[1], 1.0, "request %d took %.2fs" % (i, r[1]))

    def test_R9_export_import_and_restart_at_volume(self):
        summary = self.timed("GET", "/summary", OPS)
        t0 = time.time()
        st, doc = self.srv.request("GET", "/_test/export", timeout=15)
        self.assertEqual(st, 200)
        self.assertLess(time.time() - t0, 1.0, "export over the 1 s limit")
        t0 = time.time()
        self.assertEqual(self.srv.request("POST", "/_test/import", body=doc, timeout=30)[0], 204)
        self.assertLess(time.time() - t0, 10.0)
        self.assertEqual(self.timed("GET", "/summary", OPS), summary)
        self.srv.kill()
        t0 = time.time()
        type(self).srv = Server(self.srv.data_dir).start(wait=60)
        self.assertLess(time.time() - t0, 60.0)
        self.assertEqual(self.timed("GET", "/summary", OPS), summary)


if __name__ == "__main__":
    unittest.main()
