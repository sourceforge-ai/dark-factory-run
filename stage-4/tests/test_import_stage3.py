"""K6 tests: stage 4 takes over the state of a stage-3 service (stage-4 spec "Upgrades") and round-trips its own export.

The documents are REAL: the frozen stage-3 service (../stage-3, `python -m app` in its own directory) is driven through
a scripted scenario (ecosystems, requires, exploited flag, change, token, yank, freeze, plan, stored refusals, history)
and `GET /_test/export` is taken from it.

  J1  import is 204; exposures equal stage 3's plus `accepted_until: null`; advisories equal stage 3's plus
      `amended_day: null` and `withdrawn_day: null`; summary, deployments, as_of reads equal stage 3's
  J2  completed responses recorded before the export repeat byte-identical (no amended_day / accepted_until), also after a restart
  J3  scans below the document's highest day are 409 stale_time (the floor is that day, not highest - 14); at or above
      it they are accepted, and after a higher day arrives late scans down to max(floor, highest - 14) are accepted
  J4  `known` below the document's highest day is 422; at or above it works (and equals the plain `as_of` read)
  J5  the quarter continues (stale_time, one plan per day, yanks, freezes, tokens); the new features work on imported state
  J6  junk, altered and truncated documents are 422 and change nothing
  J7  stage 4's own export round-trips amendments, withdrawals, acceptances, late scans, as_of and known answers, and replays
  J8  exports of stage 1 and stage 2 are still accepted

Assumption (spec silent): `as_of` alone is NOT limited by the floor after a stage-3 import, because a stage-3 document carries
its history; only scans and `known` are.
"""
import copy
import json
import os
import subprocess
import sys
import time
import unittest

from tests.helpers import FEED, OPS, SCANNER, T1, T2, STAGE_DIR, WORLD, Server, free_port
from tests.test_import_stage1 import Stage1Server, scenario as scenario1
from tests.test_import_stage2 import Stage2Server, scenario as scenario2, strip, contains_key

STAGE3_DIR = os.path.join(os.path.dirname(STAGE_DIR), "stage-3")
T1_NEW = "team1-new-tok"
NEW = ("amended_day", "withdrawn_day", "accepted_until")
HIGHEST = 4


class Stage3Server(Server):
    """The frozen stage-3 service."""

    def start(self, wait=20.0):
        self.port = free_port()
        env = dict(os.environ, PORT=str(self.port), DATA_DIR=self.data_dir)
        self.proc = subprocess.Popen([sys.executable, "-m", "app"], cwd=STAGE3_DIR, env=env,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        end = time.time() + wait
        while time.time() < end:
            if self.proc.poll() is not None:
                raise RuntimeError("stage-3 server exited with %s" % self.proc.returncode)
            try:
                if self.request("GET", "/health", timeout=1)[0] == 200:
                    return self
            except OSError:
                pass
            time.sleep(0.05)
        self.kill()
        raise RuntimeError("stage-3 server not healthy in time")


def tampered(doc):
    """Valid-looking documents with one thing altered (the checksum no longer matches). Variants whose path is
    missing in the document's layout are left out; the checksum variant is always there."""
    out = {}

    def variant(name, fn):
        d = copy.deepcopy(doc)
        try:
            fn(d)
        except (KeyError, IndexError, TypeError):
            return
        out[name] = d

    def checksum(d):
        c = d["checksum"]
        d["checksum"] = ("0" if c[0] != "0" else "1") + c[1:]

    def day(d):
        d["snapshot"]["day"] += 1

    def token(d):
        d["snapshot"]["data"]["tokens"]["feed-tok"] = "ops"

    def release(d):
        r = d["snapshot"]["data"]["releases"]
        r[sorted(r)[0]]["versions"][0]["version"] += "9"
    for n, f in (("checksum", checksum), ("day", day), ("token-role", token), ("release", release)):
        variant(n, f)
    return out


def scenario3(s3):
    rec = []

    def go(name, method, path, token, body, key, expect):
        st, resp = s3.request(method, path, token, body, key=key, timeout=5)
        assert st == expect, "stage-3 %s gave %s %s, expected %s" % (name, st, resp, expect)
        rec.append((name, method, path, token, body, key, st, resp))

    s3.reset()
    go("rel-z1", "POST", "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0}, "m-1", 201)
    go("rel-z2", "POST", "/releases", FEED, {"package": "libz", "version": "1.2.0", "day": 0}, "m-2", 201)
    go("rel-api", "POST", "/releases", FEED, {"package": "api", "version": "1.0.0", "day": 0,
                                              "requires": [{"package": "libz", "range": {"introduced": None, "fixed": "1.2.0"}}]}, "m-2b", 201)
    go("rel-h1", "POST", "/releases", FEED, {"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 0}, "m-3", 201)
    go("rel-h2", "POST", "/releases", FEED, {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0}, "m-4", 201)
    go("rel-c1", "POST", "/releases", FEED, {"ecosystem": "crane", "package": "app", "version": "1.0-1", "day": 1}, "m-5", 201)
    go("adv-A1", "POST", "/advisories", FEED, {"advisory_id": "A1", "package": "libz", "severity": 75, "likelihood": 120, "day": 1,
                                               "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}]}, "m-6", 201)
    go("adv-H1", "POST", "/advisories", FEED, {"advisory_id": "H1", "ecosystem": "heron", "package": "libz", "severity": 95, "likelihood": 5, "day": 1,
                                               "ranges": [{"introduced": None, "fixed": "2.0"}]}, "m-7", 201)
    go("scan-d1", "POST", "/deployments/d1/scans", SCANNER,
       {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}, {"package": "api", "version": "1.0.0"},
                               {"ecosystem": "heron", "package": "libz", "version": "1.0"},
                               {"ecosystem": "crane", "package": "app", "version": "1.0-1"}]}, "m-8", 200)
    go("scan-d3", "POST", "/deployments/d3/scans", SCANNER, {"day": 2, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]}, "m-9", 200)
    go("exploited", "POST", "/advisories/A1/exploited", FEED, {"day": 2}, "m-10", 200)
    go("change-d2", "POST", "/deployments/d2/changes", OPS, {"day": 2, "criticality": 5, "windows": [3]}, "m-11", 200)
    go("token", "POST", "/tokens", OPS, {"team_id": "t1", "token": T1_NEW, "day": 3}, "m-12", 200)
    go("yank", "POST", "/yanks", FEED, {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 3}, "m-13", 200)
    go("freeze", "POST", "/freezes", OPS, {"deployment_id": "d3", "from": 5, "until": 6, "day": 3}, "m-14", 201)
    go("plan-3", "POST", "/plans", OPS, {"day": 3, "slots": 2}, "m-15", 201)
    go("scan-d1-b", "POST", "/deployments/d1/scans", SCANNER,
       {"day": HIGHEST, "packages": [{"package": "libz", "version": "1.0.0"}, {"package": "api", "version": "1.0.0"},
                                     {"ecosystem": "heron", "package": "libz", "version": "1.0"}]}, "m-16", 200)
    go("stale", "POST", "/releases", FEED, {"package": "libz", "version": "9.9.9", "day": 1}, "m-17", 409)
    go("replan", "POST", "/plans", OPS, {"day": 3, "slots": 9}, "m-18", 409)
    go("already-yanked", "POST", "/yanks", FEED, {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 4}, "m-19", 409)
    return rec


class ImportCase(unittest.TestCase):
    s3 = s4 = doc = rec = boot_error = None

    @classmethod
    def setUpClass(cls):
        try:
            if not os.path.isdir(STAGE3_DIR):
                raise RuntimeError("frozen stage-3 directory missing: %s" % STAGE3_DIR)
            cls.s3 = Stage3Server().start()
            cls.rec = scenario3(cls.s3)
            st, cls.doc = cls.s3.request("GET", "/_test/export", timeout=10)
            assert st == 200, "stage-3 export gave %s" % st
            cls.s4 = Server().start()
        except Exception as e:
            cls.boot_error = e

    @classmethod
    def tearDownClass(cls):
        for s in (cls.s3, cls.s4):
            if s:
                s.stop()

    def setUp(self):
        if self.boot_error:
            self.fail("setup failed: %s" % self.boot_error)
        self.assertEqual(self.s4.request("POST", "/_test/reset", body=WORLD, timeout=10)[0], 204)
        self.assertEqual(self.s4.request("POST", "/_test/import", body=copy.deepcopy(self.doc), timeout=10)[0], 204)
        self.assertEqual(self.s3.request("POST", "/_test/import", body=copy.deepcopy(self.doc), timeout=10)[0], 204)

    def both(self, method, path, token, body=None, key=None):
        return (self.s3.request(method, path, token, body, key=key, timeout=5),
                self.s4.request(method, path, token, body, key=key, timeout=5))

    def r4(self, method, path, token, body=None, key=None):
        return self.s4.request(method, path, token, body, key=key, timeout=5)

    def scan(self, d, day, key, pk=None):
        return self.r4("POST", "/deployments/%s/scans" % d, SCANNER, {"day": day, "packages": pk or []}, key)


class Import(ImportCase):
    def test_J1_import_is_204(self):
        self.assertEqual(self.s4.request("POST", "/_test/import", body=copy.deepcopy(self.doc), timeout=10)[0], 204)

    def test_J1_exposures_equal_stage3_plus_accepted_until_null(self):
        a, b = self.both("GET", "/exposures?limit=500", OPS)
        self.assertEqual((a[0], b[0]), (200, 200))
        self.assertGreaterEqual(len(a[1]["exposures"]), 3)
        self.assertEqual(strip(b[1], NEW), a[1])
        for e in b[1]["exposures"]:
            self.assertIn("accepted_until", e)
            self.assertIsNone(e["accepted_until"])
        self.assertEqual({e["ecosystem"] for e in b[1]["exposures"]}, {"plain", "heron"})
        self.assertTrue(any(e["via"] == ["api"] for e in b[1]["exposures"]))     # via kept from imported requires

    def test_J1_advisories_gain_null_amended_and_withdrawn_days(self):
        for aid in ("A1", "H1"):
            with self.subTest(advisory=aid):
                a, b = self.both("GET", "/advisories/%s" % aid, OPS)
                self.assertEqual((a[0], b[0]), (200, 200))
                adv = b[1]["advisory"]
                self.assertIn("amended_day", adv)
                self.assertIn("withdrawn_day", adv)
                self.assertIsNone(adv["amended_day"])
                self.assertIsNone(adv["withdrawn_day"])
                self.assertEqual(strip(b[1], NEW), a[1])

    def test_J1_reads_agree_with_stage3(self):
        paths = ["/exposures?ecosystem=heron&limit=500", "/summary", "/deployments/d1", "/deployments/d2", "/deployments/d3",
                 "/exposures?deployment_id=d1", "/exposures?limit=2"]
        for day in range(0, HIGHEST + 1):
            paths += ["/exposures?limit=500&as_of=%d" % day, "/summary?as_of=%d" % day, "/deployments/d1?as_of=%d" % day]
        for path in paths:
            with self.subTest(path=path):
                a, b = self.both("GET", path, OPS)
                self.assertEqual(a[0], b[0])
                self.assertEqual(strip(b[1], NEW), a[1])

    def test_J1_teams_read_like_stage3(self):
        for path in ("/deployments/d1", "/exposures?limit=500", "/deployments/d3"):
            for tok in (T1_NEW, T2):
                with self.subTest(path=path, tok=tok):
                    a, b = self.both("GET", path, tok)
                    self.assertEqual(a[0], b[0])
                    self.assertEqual(strip(b[1], NEW), a[1])
        self.assertEqual(self.r4("GET", "/deployments/d1", T1)[0], 401)

    def test_J2_completed_responses_are_repeated_exactly(self):
        self.assertGreaterEqual(len(self.rec), 19)
        for name, method, path, token, body, key, status, resp in self.rec:
            with self.subTest(request=name):
                st, got = self.r4(method, path, token, body, key)
                self.assertEqual(st, status)
                self.assertEqual(got, resp)
                self.assertFalse(any(contains_key(got, k) for k in NEW))

    def test_J2_same_key_other_body_is_reuse(self):
        _, method, path, token, body, key, _, _ = next(r for r in self.rec if r[0] == "adv-A1")
        st, got = self.r4(method, path, token, dict(body, severity=76), key)
        self.assertEqual((st, got["error"]["code"]), (409, "idempotency_key_reuse"))

    def test_J2_replays_survive_a_restart_after_import(self):
        srv = Server().start()
        try:
            self.assertEqual(srv.request("POST", "/_test/import", body=copy.deepcopy(self.doc), timeout=10)[0], 204)
            srv.kill()
            again = Server(srv.data_dir).start()
            try:
                for name in ("rel-z1", "adv-A1", "plan-3", "stale", "yank", "freeze", "replan"):
                    _, method, path, token, body, key, status, resp = next(r for r in self.rec if r[0] == name)
                    self.assertEqual(again.request(method, path, token, body, key=key), (status, resp), name)
                self.assertEqual(again.request("POST", "/deployments/d1/scans", SCANNER, {"day": HIGHEST - 1, "packages": []}, key="x-r")[0], 409)
                st, adv = again.request("GET", "/advisories/A1", OPS)
                self.assertEqual((adv["advisory"]["amended_day"], adv["advisory"]["withdrawn_day"]), (None, None))
            finally:
                again.stop()
        finally:
            srv.own_dir = True
            srv.stop()


class Floor(ImportCase):
    def test_J3_a_scan_below_the_documents_highest_day_is_stale_time(self):
        for day in (HIGHEST - 1, HIGHEST - 2, 0):
            with self.subTest(day=day):
                st, body = self.scan("d2", day, "j3-%d" % day)
                self.assertEqual((st, body["error"]["code"]), (409, "stale_time"))

    def test_J3_a_scan_at_the_highest_day_is_accepted(self):
        self.assertEqual(self.scan("d2", HIGHEST, "j3-a")[0], 200)

    def test_J3_the_floor_is_not_highest_minus_14_when_that_is_lower(self):
        # a stage-4 service with highest 4 would take day 0 (4 - 14 < 0); after an import it must not
        self.assertEqual(self.scan("d3", 0, "j3-b")[0], 409)

    def test_J3_after_a_higher_day_late_scans_down_to_14_below_it_are_accepted(self):
        self.assertEqual(self.r4("POST", "/releases", FEED, {"package": "libq", "version": "1.0.0", "day": 18}, "j3-c")[0], 201)
        self.assertEqual(self.scan("d2", 4, "j3-d")[0], 200)                     # 18 - 14, and the floor
        self.assertEqual(self.scan("d2", 10, "j3-e")[0], 200)
        st, body = self.scan("d2", 3, "j3-f")                                    # below both
        self.assertEqual((st, body["error"]["code"]), (409, "stale_time"))

    def test_J3_the_floor_holds_while_the_14_day_window_is_wider(self):
        self.assertEqual(self.r4("POST", "/releases", FEED, {"package": "libq", "version": "1.0.0", "day": 12}, "j3-g")[0], 201)
        self.assertEqual(self.scan("d2", 4, "j3-h")[0], 200)
        st, body = self.scan("d2", 3, "j3-i")          # 12 - 14 < 3 < the floor 4
        self.assertEqual((st, body["error"]["code"]), (409, "stale_time"))

    def test_J3_other_requests_keep_the_plain_rule(self):
        st, body = self.r4("POST", "/releases", FEED, {"package": "libq", "version": "1.0.0", "day": HIGHEST - 1}, "j3-j")
        self.assertEqual((st, body["error"]["code"]), (409, "stale_time"))
        st, body = self.r4("POST", "/advisories/A1/exploited", FEED, {"day": HIGHEST - 1}, "j3-k")
        self.assertEqual((st, body["error"]["code"]), (409, "stale_time"))

    def test_J3_a_scan_after_import_changes_what_ran_from_then_on(self):
        # d3 ran heron libz 1.0 since day 2; an empty scan on day 6 removes it from day 6 only
        self.assertEqual(self.r4("POST", "/releases", FEED, {"package": "libq", "version": "1.0.0", "day": 9}, "j3-l")[0], 201)
        self.assertEqual(self.scan("d3", 6, "j3-m", [])[0], 200)
        _, past = self.r4("GET", "/exposures?deployment_id=d3&as_of=5", OPS)
        self.assertEqual([e["advisory_id"] for e in past["exposures"]], ["H1"])
        _, now = self.r4("GET", "/exposures?deployment_id=d3&as_of=6", OPS)
        self.assertEqual(now["exposures"], [])

    def test_J4_known_below_the_documents_highest_day_is_422(self):
        for as_of, known in ((0, 3), (1, 2), (3, 3), (2, 2)):
            for path in ("/exposures?as_of=%d&known=%d", "/summary?as_of=%d&known=%d"):
                with self.subTest(path=path, as_of=as_of, known=known):
                    st, body = self.r4("GET", path % (as_of, known), OPS)
                    self.assertEqual((st, body["error"]["code"]), (422, "validation_failed"))

    def test_J4_known_at_the_documents_highest_day_equals_the_plain_read(self):
        for as_of in range(0, HIGHEST + 1):
            for path in ("/exposures?limit=500&as_of=%d", "/summary?as_of=%d"):
                with self.subTest(path=path, as_of=as_of):
                    got = self.r4("GET", (path % as_of) + "&known=%d" % HIGHEST, OPS)
                    self.assertEqual(got[0], 200, got)
                    self.assertEqual(got, self.r4("GET", path % as_of, OPS))

    def test_J4_known_above_the_highest_day_and_without_as_of_is_still_422(self):
        for q in ("as_of=2&known=%d" % (HIGHEST + 1), "known=%d" % HIGHEST, "as_of=%d&known=1" % HIGHEST):
            with self.subTest(q=q):
                st, body = self.r4("GET", "/exposures?" + q, OPS)
                self.assertEqual((st, body["error"]["code"]), (422, "validation_failed"))

    def test_J4_the_floor_stays_for_known_after_the_quarter_continues(self):
        self.assertEqual(self.r4("POST", "/releases", FEED, {"package": "libq", "version": "1.0.0", "day": 9}, "j4-a")[0], 201)
        self.assertEqual(self.r4("GET", "/summary?as_of=3&known=%d" % HIGHEST, OPS)[0], 200)
        self.assertEqual(self.r4("GET", "/summary?as_of=3&known=%d" % (HIGHEST - 1), OPS)[0], 422)
        self.assertEqual(self.r4("GET", "/summary?as_of=3&known=9", OPS)[0], 200)

    def test_J4_known_after_import_hides_later_requests(self):
        # a release of day 9 comes first, then a late scan of day 4: with known = 4 neither has happened yet
        self.assertEqual(self.r4("POST", "/releases", FEED, {"package": "libq", "version": "1.0.0", "day": 9}, "j5-a")[0], 201)
        self.assertEqual(self.scan("d1", HIGHEST, "j5-b", [{"package": "libz", "version": "1.2.0"}])[0], 200)
        known = self.r4("GET", "/exposures?limit=500&deployment_id=d1&as_of=%d&known=%d" % (HIGHEST, HIGHEST), OPS)
        plain = self.r4("GET", "/exposures?limit=500&deployment_id=d1&as_of=%d" % HIGHEST, OPS)
        self.assertEqual(known[0], 200, known)
        self.assertGreater(len(known[1]["exposures"]), len(plain[1]["exposures"]))
        self.assertEqual(plain[1]["exposures"], [])


class Continues(ImportCase):
    def test_J5_the_quarter_continues(self):
        st, body = self.r4("POST", "/releases", FEED, {"package": "libz", "version": "2.0.0", "day": 2}, "k5-a")
        self.assertEqual((st, body["error"]["code"]), (409, "stale_time"))
        st, body = self.r4("POST", "/plans", OPS, {"day": 3, "slots": 1}, "k5-b")
        self.assertEqual((st, body["error"]["code"]), (409, "stale_time"))
        self.assertEqual(self.r4("POST", "/plans", OPS, {"day": HIGHEST, "slots": 1}, "k5-b2")[0], 201)
        st, body = self.r4("POST", "/plans", OPS, {"day": HIGHEST, "slots": 1}, "k5-b3")
        self.assertEqual((st, body["error"]["code"]), (409, "already_planned"))
        st, body = self.r4("POST", "/yanks", FEED, {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": HIGHEST}, "k5-c")
        self.assertEqual((st, body["error"]["code"]), (409, "already_yanked"))
        st, body = self.r4("POST", "/tokens", OPS, {"team_id": "t2", "token": T1, "day": HIGHEST}, "k5-d")
        self.assertEqual((st, body["error"]["code"]), (409, "token_taken"))

    def test_J5_the_freeze_and_yank_imported_still_hold_in_plans(self):
        st, plan = self.r4("POST", "/plans", OPS, {"day": 5, "slots": 9}, "k5-f")
        self.assertEqual(st, 201, plan)
        self.assertNotIn("d3", {u["deployment_id"] for u in plan["plan"]["upgrades"]})
        for u in plan["plan"]["upgrades"]:
            self.assertNotEqual((u["ecosystem"], u["package"], u["version"]), ("heron", "libz", "2.0"))

    def test_J5_follow_up_writes_answer_like_stage3(self):
        steps = [("POST", "/releases", FEED, {"ecosystem": "heron", "package": "libz", "version": "2.1", "day": 4}, "j1"),
                 ("POST", "/advisories", FEED, {"advisory_id": "A9", "ecosystem": "crane", "package": "app", "severity": 40, "likelihood": 1, "day": 4,
                                                "ranges": [{"introduced": "1.0", "fixed": "2.0"}]}, "j3"),
                 ("POST", "/freezes", OPS, {"deployment_id": "d2", "from": 4, "until": 9, "day": 4}, "j4"),
                 ("POST", "/yanks", FEED, {"ecosystem": "heron", "package": "libz", "version": "2.1", "day": 5}, "j6")]
        for method, path, token, body, key in steps:
            with self.subTest(path=path, key=key):
                a, b = self.both(method, path, token, body, key)
                self.assertEqual(a[0], b[0])
                self.assertEqual(strip(b[1], NEW), a[1])
        for path in ("/exposures?limit=500", "/summary", "/deployments/d3", "/advisories/A9"):
            with self.subTest(read=path):
                a, b = self.both("GET", path, OPS)
                self.assertEqual(strip(b[1], NEW), a[1])

    def test_J5_amend_withdraw_and_accept_work_on_imported_state(self):
        st, body = self.r4("POST", "/advisories/A1/amendments", FEED, {"day": HIGHEST, "severity": 90}, "k5-g")
        self.assertEqual(st, 200, body)
        self.assertEqual((body["advisory"]["severity"], body["advisory"]["amended_day"], body["advisory"]["withdrawn_day"]), (90, HIGHEST, None))
        st, body = self.r4("POST", "/acceptances", OPS, {"deployment_id": "d1", "advisory_id": "A1", "until": 30, "day": HIGHEST}, "k5-h")
        self.assertEqual(st, 201, body)
        _, ex = self.r4("GET", "/exposures?deployment_id=d1&limit=500", OPS)
        accepted = {e["advisory_id"]: e["accepted_until"] for e in ex["exposures"]}
        self.assertEqual(accepted["A1"], 30)
        st, body = self.r4("POST", "/advisories/H1/withdrawal", FEED, {"day": HIGHEST}, "k5-i")
        self.assertEqual((st, body["advisory"]["withdrawn_day"]), (200, HIGHEST))
        _, ex = self.r4("GET", "/exposures?deployment_id=d3", OPS)
        self.assertEqual(ex["exposures"], [])
        # the past, as imported, is untouched
        _, past = self.r4("GET", "/exposures?deployment_id=d3&as_of=3", OPS)
        a3 = self.s3.request("GET", "/exposures?deployment_id=d3&as_of=3", OPS)[1]
        self.assertEqual(strip(past, NEW), a3)


class Rejected(ImportCase):
    def state(self):
        return [self.r4("GET", p, OPS) for p in ("/exposures?limit=500", "/summary", "/deployments/d1", "/advisories/A1")]

    def test_J6_junk_is_422_and_changes_nothing(self):
        before = self.state()
        for junk in ({}, [], "x", None, 5, {"format": "exposure-export"}, {"format": "nope", "version": 1}, {"teams": [], "deployments": []}):
            with self.subTest(junk=junk):
                st, body = self.s4.request("POST", "/_test/import", None, junk if junk is not None else None, raw=json.dumps(junk).encode(), timeout=10)
                self.assertEqual((st, body["error"]["code"]), (422, "validation_failed"))
        self.assertEqual(self.state(), before)

    def test_J6_altered_and_truncated_stage3_exports_are_422(self):
        before = self.state()
        text = json.dumps(self.doc)
        for name, doc in tampered(self.doc).items():
            with self.subTest(change=name):
                st, body = self.r4("POST", "/_test/import", None, doc)
                self.assertEqual((st, body["error"]["code"]), (422, "validation_failed"))
        st, body = self.s4.request("POST", "/_test/import", raw=text[: len(text) // 2].encode(), timeout=10)
        self.assertEqual((st, body["error"]["code"]), (422, "validation_failed"))
        st, body = self.s4.request("POST", "/_test/import", raw=b"{not json", timeout=10)
        self.assertEqual((st, body["error"]["code"]), (422, "validation_failed"))
        self.assertEqual(self.state(), before)
        st, body = self.scan("d2", HIGHEST - 1, "j6-z")
        self.assertEqual((st, body["error"]["code"]), (409, "stale_time"))          # the floor is still the document's


class Own(unittest.TestCase):
    """J7: stage 4's own export."""
    srv = boot_error = None

    @classmethod
    def setUpClass(cls):
        try:
            cls.srv = Server().start()
        except Exception as e:
            cls.boot_error = e

    @classmethod
    def tearDownClass(cls):
        if cls.srv:
            cls.srv.stop()

    def setUp(self):
        if self.boot_error:
            self.fail("server did not start: %s" % self.boot_error)
        self.srv.reset()

    def run_scenario(self):
        s = self.srv
        rec = []

        def go(name, method, path, token, body, key, expect):
            st, resp = s.request(method, path, token, body, key=key)
            self.assertEqual(st, expect, (name, resp))
            rec.append((name, method, path, token, body, key, st, resp))
        go("r1", "POST", "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0}, "o-1", 201)
        go("r2", "POST", "/releases", FEED, {"package": "libz", "version": "1.2.0", "day": 0}, "o-2", 201)
        go("r3", "POST", "/releases", FEED, {"package": "libq", "version": "1.0.0", "day": 0}, "o-3", 201)
        go("a1", "POST", "/advisories", FEED, {"advisory_id": "A1", "package": "libz", "severity": 75, "likelihood": 5, "day": 0,
                                               "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}]}, "o-4", 201)
        go("a2", "POST", "/advisories", FEED, {"advisory_id": "A2", "package": "libq", "severity": 50, "likelihood": 5, "day": 0,
                                               "ranges": [{"introduced": None, "fixed": "2.0.0"}]}, "o-5", 201)
        go("a3", "POST", "/advisories", FEED, {"advisory_id": "A3", "package": "libz", "severity": 10, "likelihood": 5, "day": 0,
                                               "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}]}, "o-6", 201)
        go("s1", "POST", "/deployments/d1/scans", SCANNER, {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}, {"package": "libq", "version": "1.0.0"}]}, "o-7", 200)
        go("s2", "POST", "/deployments/d2/scans", SCANNER, {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]}, "o-8", 200)
        go("am1", "POST", "/advisories/A1/amendments", FEED, {"day": 3, "severity": 90}, "o-9", 200)
        go("am2", "POST", "/advisories/A1/amendments", FEED, {"day": 4, "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}]}, "o-10", 200)
        go("x1", "POST", "/advisories/A1/exploited", FEED, {"day": 4, "since": 2}, "o-11", 200)
        go("acc", "POST", "/acceptances", OPS, {"deployment_id": "d1", "advisory_id": "A2", "until": 20, "day": 4}, "o-12", 201)
        go("wd", "POST", "/advisories/A3/withdrawal", FEED, {"day": 5}, "o-13", 200)
        go("late-s", "POST", "/deployments/d2/scans", SCANNER, {"day": 3, "packages": [{"package": "libz", "version": "1.2.0"}]}, "o-14", 200)
        go("s3", "POST", "/deployments/d1/scans", SCANNER, {"day": 6, "packages": [{"package": "libz", "version": "1.0.0"}, {"package": "libq", "version": "1.0.0"}]}, "o-15", 200)
        go("refuse-amend", "POST", "/advisories/A3/amendments", FEED, {"day": 6, "severity": 5}, "o-16", 409)
        go("refuse-acc", "POST", "/acceptances", OPS, {"deployment_id": "d1", "advisory_id": "A3", "until": 9, "day": 6}, "o-17", 409)
        go("r4", "POST", "/releases", FEED, {"package": "libz", "version": "1.3.0", "day": 20}, "o-18", 201)
        go("late-s2", "POST", "/deployments/d2/scans", SCANNER, {"day": 7, "packages": [{"package": "libz", "version": "1.2.0"}]}, "o-19", 200)
        go("stale-s", "POST", "/deployments/d2/scans", SCANNER, {"day": 5, "packages": []}, "o-20", 409)
        go("plan", "POST", "/plans", OPS, {"day": 20, "slots": 3}, "o-21", 201)
        return rec

    def reads(self):
        s = self.srv
        reads = {}
        paths = []
        for day in range(0, 21):
            paths += ["/exposures?limit=500&as_of=%d" % day, "/summary?as_of=%d" % day, "/deployments/d1?as_of=%d" % day,
                      "/deployments/d2?as_of=%d" % day]
        for as_of in (0, 1, 2, 3, 4, 5, 6):
            for known in (as_of, 4, 6, 7, 20):
                if known >= as_of:
                    paths += ["/exposures?limit=500&as_of=%d&known=%d" % (as_of, known), "/summary?as_of=%d&known=%d" % (as_of, known)]
        paths += ["/exposures?limit=500", "/summary", "/deployments/d1", "/deployments/d2", "/advisories/A1", "/advisories/A2", "/advisories/A3"]
        for p in paths:
            reads[p] = s.request("GET", p, OPS)
        return reads

    def test_J7_round_trip_with_amendments_withdrawals_acceptances_late_scans_and_known(self):
        s = self.srv
        rec = self.run_scenario()
        reads = self.reads()
        _, a1 = s.request("GET", "/advisories/A1", OPS)
        self.assertEqual((a1["advisory"]["amended_day"], a1["advisory"]["exploited_day"]), (4, 2))
        self.assertEqual(s.request("GET", "/advisories/A3", OPS)[1]["advisory"]["withdrawn_day"], 5)
        st, doc = s.request("GET", "/_test/export", timeout=10)
        self.assertEqual(st, 200)
        s.reset()
        self.assertEqual(s.request("GET", "/exposures", OPS), (200, {"exposures": [], "has_more": False}))
        self.assertEqual(s.request("POST", "/_test/import", body=doc, timeout=10)[0], 204)
        for p, want in reads.items():
            self.assertEqual(s.request("GET", p, OPS), want, p)
        for name, method, path, token, body, key, status, resp in rec:
            with self.subTest(replay=name):
                self.assertEqual(s.request(method, path, token, body, key=key), (status, resp))

    def test_J7_round_trip_survives_a_restart_and_the_quarter_continues(self):
        s = self.srv
        self.run_scenario()
        reads = self.reads()
        st, doc = s.request("GET", "/_test/export", timeout=10)
        self.assertEqual(st, 200)
        fresh = Server().start()
        try:
            self.assertEqual(fresh.request("POST", "/_test/import", body=doc, timeout=10)[0], 204)
            fresh.kill()
            again = Server(fresh.data_dir).start()
            try:
                for p, want in reads.items():
                    self.assertEqual(again.request("GET", p, OPS), want, p)
                # its own export carries no floor: highest is 20, late scans down to day 6 are accepted, day 5 is not
                self.assertEqual(again.request("POST", "/deployments/d2/scans", SCANNER, {"day": 6, "packages": []}, key="n-1")[0], 200)
                st, body = again.request("POST", "/deployments/d2/scans", SCANNER, {"day": 5, "packages": []}, key="n-2")
                self.assertEqual((st, body["error"]["code"]), (409, "stale_time"))
                st, body = again.request("POST", "/advisories/A3/exploited", FEED, {"day": 20}, key="n-3")
                self.assertEqual((st, body["error"]["code"]), (409, "withdrawn"))
                st, body = again.request("POST", "/acceptances", OPS, {"deployment_id": "d1", "advisory_id": "A1", "until": 30, "day": 20}, key="n-4")
                self.assertEqual(st, 201, body)
            finally:
                again.stop()
        finally:
            fresh.own_dir = True
            fresh.stop()

    def test_J7_tampered_own_export_is_422(self):
        s = self.srv
        self.run_scenario()
        st, doc = s.request("GET", "/_test/export", timeout=10)
        text = json.dumps(doc)
        before = s.request("GET", "/exposures?limit=500", OPS)
        for name, bad in tampered(doc).items():
            with self.subTest(change=name):
                st, body = s.request("POST", "/_test/import", body=bad, timeout=10)
                self.assertEqual((st, body["error"]["code"]), (422, "validation_failed"))
        st, body = s.request("POST", "/_test/import", raw=text[:-5].encode(), timeout=10)
        self.assertEqual((st, body["error"]["code"]), (422, "validation_failed"))
        self.assertEqual(s.request("GET", "/exposures?limit=500", OPS), before)

    def test_J7_empty_round_trip(self):
        st, doc = self.srv.request("GET", "/_test/export", timeout=10)
        self.assertEqual(st, 200)
        self.assertEqual(self.srv.request("POST", "/_test/import", body=doc, timeout=10)[0], 204)
        self.assertEqual(self.srv.request("GET", "/exposures", OPS), (200, {"exposures": [], "has_more": False}))


class Older(unittest.TestCase):
    """J8: exports of stage 1 and stage 2 are still accepted."""
    boot_error = s1 = s2 = s4 = doc1 = doc2 = None

    @classmethod
    def setUpClass(cls):
        try:
            cls.s1 = Stage1Server().start()
            scenario1(cls.s1)
            cls.doc1 = cls.s1.request("GET", "/_test/export", timeout=10)[1]
            cls.s2 = Stage2Server().start()
            scenario2(cls.s2)
            cls.doc2 = cls.s2.request("GET", "/_test/export", timeout=10)[1]
            cls.s4 = Server().start()
        except Exception as e:
            cls.boot_error = e

    @classmethod
    def tearDownClass(cls):
        for s in (cls.s1, cls.s2, cls.s4):
            if s:
                s.stop()

    def setUp(self):
        if self.boot_error:
            self.fail("setup failed: %s" % self.boot_error)
        self.assertEqual(self.s4.request("POST", "/_test/reset", body=WORLD, timeout=10)[0], 204)

    def test_J8_stage2_export_imports_and_reads_like_stage2(self):
        self.assertEqual(self.s2.request("POST", "/_test/import", body=copy.deepcopy(self.doc2), timeout=10)[0], 204)
        self.assertEqual(self.s4.request("POST", "/_test/import", body=copy.deepcopy(self.doc2), timeout=10)[0], 204)
        for path in ("/exposures?limit=500", "/summary", "/deployments/d1", "/deployments/d3", "/advisories/A1"):
            with self.subTest(path=path):
                a = self.s2.request("GET", path, OPS)
                b = self.s4.request("GET", path, OPS)
                self.assertEqual(a[0], b[0])
                self.assertEqual(strip(b[1], ("via", "requires") + NEW), a[1])

    def test_J8_stage1_export_imports_and_reads_like_stage1(self):
        self.assertEqual(self.s1.request("POST", "/_test/import", body=copy.deepcopy(self.doc1), timeout=10)[0], 204)
        self.assertEqual(self.s4.request("POST", "/_test/import", body=copy.deepcopy(self.doc1), timeout=10)[0], 204)
        for path in ("/exposures?limit=500", "/summary", "/deployments/d1", "/advisories/A1"):
            with self.subTest(path=path):
                a = self.s1.request("GET", path, OPS)
                b = self.s4.request("GET", path, OPS)
                self.assertEqual(a[0], b[0])
                self.assertEqual(strip(b[1], ("via", "requires", "ecosystem") + NEW), strip(a[1], ("ecosystem",)))

    def test_J8_truncated_stage1_document_is_422(self):
        text = json.dumps(self.doc1)
        st, body = self.s4.request("POST", "/_test/import", raw=text[: len(text) // 2].encode(), timeout=10)
        self.assertEqual((st, body["error"]["code"]), (422, "validation_failed"))


if __name__ == "__main__":
    unittest.main()
