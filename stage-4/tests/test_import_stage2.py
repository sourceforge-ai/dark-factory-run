"""H5 tests: stage 3 takes over the state of a stage-2 service (stage-3 spec "Upgrades"; ledger T11, T13).

The documents are REAL: the frozen stage-2 service (../stage-2, started with `python -m app` in its own directory) is
driven through a scripted scenario with ecosystems, a yank and a freeze, and `GET /_test/export` is taken from it.

  I1  import returns 204; ecosystems are kept; exposures equal stage 2's plus `via` (nothing requires anything)
  I2  the imported releases require nothing: new releases that require them change `via`
  I3  completed responses recorded before the export are repeated exactly (no `requires`, no `via`)
  I4  `as_of` below the highest day the document records is 422 on /exposures, /summary and /deployments/{id};
      at or above it works and, at that day, equals the plain read
  I5  the quarter continues: stale_time, one plan per day, yanks, freezes, tokens
  I6  junk, altered and truncated documents are 422 and change nothing
  I7  stage 3's own export (requires, history) round-trips, `as_of` answers identical
"""
import copy
import json
import os
import subprocess
import sys
import time
import unittest

from tests.helpers import FEED, OPS, SCANNER, T1, T2, STAGE_DIR, WORLD, Server, free_port

STAGE2_DIR = os.path.join(os.path.dirname(STAGE_DIR), "stage-2")
T1_NEW = "team1-new-tok"


class Stage2Server(Server):
    """The frozen stage-2 service."""

    def start(self, wait=20.0):
        self.port = free_port()
        env = dict(os.environ, PORT=str(self.port), DATA_DIR=self.data_dir)
        self.proc = subprocess.Popen([sys.executable, "-m", "app"], cwd=STAGE2_DIR, env=env,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        end = time.time() + wait
        while time.time() < end:
            if self.proc.poll() is not None:
                raise RuntimeError("stage-2 server exited with %s" % self.proc.returncode)
            try:
                if self.request("GET", "/health", timeout=1)[0] == 200:
                    return self
            except OSError:
                pass
            time.sleep(0.05)
        self.kill()
        raise RuntimeError("stage-2 server not healthy in time")


def strip(o, keys=("via", "requires", "accepted_until", "amended_day", "withdrawn_day")):
    if isinstance(o, dict):
        return {k: strip(v, keys) for k, v in o.items() if k not in keys}
    if isinstance(o, list):
        return [strip(v, keys) for v in o]
    return o


def contains_key(o, key):
    if isinstance(o, dict):
        return key in o or any(contains_key(v, key) for v in o.values())
    if isinstance(o, list):
        return any(contains_key(v, key) for v in o)
    return False


HIGHEST = 4


def scenario(s2):
    rec = []

    def go(name, method, path, token, body, key, expect):
        st, resp = s2.request(method, path, token, body, key=key, timeout=5)
        assert st == expect, "stage-2 %s gave %s %s, expected %s" % (name, st, resp, expect)
        rec.append((name, method, path, token, body, key, st, resp))

    s2.reset()
    go("rel-z1", "POST", "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0}, "m-1", 201)
    go("rel-z2", "POST", "/releases", FEED, {"package": "libz", "version": "1.2.0", "day": 0}, "m-2", 201)
    go("rel-h1", "POST", "/releases", FEED, {"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 0}, "m-3", 201)
    go("rel-h2", "POST", "/releases", FEED, {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0}, "m-4", 201)
    go("rel-c1", "POST", "/releases", FEED, {"ecosystem": "crane", "package": "app", "version": "1.0-1", "day": 1}, "m-5", 201)
    go("adv-A1", "POST", "/advisories", FEED, {"advisory_id": "A1", "package": "libz", "severity": 75, "likelihood": 120, "day": 1,
                                               "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}]}, "m-6", 201)
    go("adv-H1", "POST", "/advisories", FEED, {"advisory_id": "H1", "ecosystem": "heron", "package": "libz", "severity": 95, "likelihood": 5, "day": 1,
                                               "ranges": [{"introduced": None, "fixed": "2.0"}]}, "m-7", 201)
    go("scan-d1", "POST", "/deployments/d1/scans", SCANNER,
       {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}, {"ecosystem": "heron", "package": "libz", "version": "1.0"},
                               {"ecosystem": "crane", "package": "app", "version": "1.0-1"}]}, "m-8", 200)
    go("scan-d3", "POST", "/deployments/d3/scans", SCANNER, {"day": 2, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]}, "m-9", 200)
    go("exploited", "POST", "/advisories/A1/exploited", FEED, {"day": 2}, "m-10", 200)
    go("change-d2", "POST", "/deployments/d2/changes", OPS, {"day": 2, "criticality": 5, "windows": [3]}, "m-11", 200)
    go("token", "POST", "/tokens", OPS, {"team_id": "t1", "token": T1_NEW, "day": 3}, "m-12", 200)
    go("yank", "POST", "/yanks", FEED, {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 3}, "m-13", 200)
    go("freeze", "POST", "/freezes", OPS, {"deployment_id": "d3", "from": 5, "until": 6, "day": 3}, "m-14", 201)
    go("plan-3", "POST", "/plans", OPS, {"day": 3, "slots": 2}, "m-15", 201)
    go("scan-d1-b", "POST", "/deployments/d1/scans", SCANNER,
       {"day": HIGHEST, "packages": [{"package": "libz", "version": "1.0.0"}, {"ecosystem": "heron", "package": "libz", "version": "1.0"}]}, "m-16", 200)
    go("stale", "POST", "/releases", FEED, {"package": "libz", "version": "9.9.9", "day": 1}, "m-17", 409)
    go("replan", "POST", "/plans", OPS, {"day": 3, "slots": 9}, "m-18", 409)
    go("already-yanked", "POST", "/yanks", FEED, {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 4}, "m-19", 409)
    return rec


class ImportCase(unittest.TestCase):
    s2 = s3 = doc = rec = boot_error = None

    @classmethod
    def setUpClass(cls):
        try:
            if not os.path.isdir(STAGE2_DIR):
                raise RuntimeError("frozen stage-2 directory missing: %s" % STAGE2_DIR)
            cls.s2 = Stage2Server().start()
            cls.rec = scenario(cls.s2)
            st, cls.doc = cls.s2.request("GET", "/_test/export", timeout=10)
            assert st == 200, "stage-2 export gave %s" % st
            cls.s3 = Server().start()
        except Exception as e:
            cls.boot_error = e

    @classmethod
    def tearDownClass(cls):
        for s in (cls.s2, cls.s3):
            if s:
                s.stop()

    def setUp(self):
        if self.boot_error:
            self.fail("setup failed: %s" % self.boot_error)
        self.assertEqual(self.s3.request("POST", "/_test/reset", body=WORLD, timeout=10)[0], 204)
        self.assertEqual(self.s3.request("POST", "/_test/import", body=copy.deepcopy(self.doc), timeout=10)[0], 204)
        self.assertEqual(self.s2.request("POST", "/_test/import", body=copy.deepcopy(self.doc), timeout=10)[0], 204)

    def both(self, method, path, token, body=None, key=None):
        return (self.s2.request(method, path, token, body, key=key, timeout=5),
                self.s3.request(method, path, token, body, key=key, timeout=5))


class Import(ImportCase):
    def test_I1_import_is_204(self):
        self.assertEqual(self.s3.request("POST", "/_test/import", body=copy.deepcopy(self.doc), timeout=10)[0], 204)

    def test_I1_exposures_equal_stage2_plus_via_and_keep_ecosystems(self):
        a, b = self.both("GET", "/exposures?limit=500", OPS)
        self.assertEqual((a[0], b[0]), (200, 200))
        self.assertGreaterEqual(len(a[1]["exposures"]), 3)
        self.assertEqual(strip(b[1]), a[1])
        self.assertEqual({e["ecosystem"] for e in b[1]["exposures"]}, {"plain", "heron"})
        for e in b[1]["exposures"]:
            self.assertEqual(e["via"], [e["package"]])           # nothing requires anything

    def test_I1_ecosystem_filter_and_reads_agree(self):
        for path in ("/exposures?ecosystem=heron&limit=500", "/exposures?ecosystem=crane", "/summary", "/deployments/d1", "/deployments/d2",
                     "/deployments/d3", "/advisories/A1", "/exposures?deployment_id=d1"):
            with self.subTest(path=path):
                a, b = self.both("GET", path, OPS)
                self.assertEqual(a[0], b[0])
                self.assertEqual(strip(b[1]), a[1])

    def test_I1_teams_read_like_stage2(self):
        for path in ("/deployments/d1", "/exposures?limit=500", "/deployments/d3"):
            for tok in (T1_NEW, T2):
                with self.subTest(path=path, tok=tok):
                    a, b = self.both("GET", path, tok)
                    self.assertEqual(a[0], b[0])
                    self.assertEqual(strip(b[1]), a[1])
        self.assertEqual(self.s3.request("GET", "/deployments/d1", T1)[0], 401)

    def test_I2_imported_releases_require_nothing(self):
        # a new release that requires an imported one changes via: the imported releases themselves had no requirements
        st, body = self.s3.request("POST", "/releases", FEED, {"package": "api", "version": "1.0.0", "day": HIGHEST, "requires": [
            {"package": "libz", "range": {"introduced": None, "fixed": None}}]}, key="i2-a")
        self.assertEqual((st, body["release"]["requires"]), (201, [{"package": "libz", "range": {"introduced": None, "fixed": None}}]))
        st, body = self.s3.request("POST", "/deployments/d1/scans", SCANNER, {"day": HIGHEST, "packages": [
            {"package": "libz", "version": "1.0.0"}, {"package": "api", "version": "1.0.0"}]}, key="i2-b")
        self.assertEqual(st, 200, body)
        _, ex = self.s3.request("GET", "/exposures?ecosystem=plain&limit=500", OPS)
        self.assertEqual([(e["deployment_id"], e["package"], e["via"]) for e in ex["exposures"]], [("d1", "libz", ["api"])])
        st, body = self.s3.request("POST", "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": HIGHEST, "requires": []}, key="i2-c")
        self.assertEqual((st, body["error"]["code"]), (409, "already_released"))

    def test_I2_a_release_may_require_an_imported_package_of_its_own_ecosystem_only(self):
        st, _ = self.s3.request("POST", "/releases", FEED, {"ecosystem": "heron", "package": "api", "version": "1.0", "day": HIGHEST, "requires": [
            {"package": "libz", "range": {"introduced": None, "fixed": None}}]}, key="i2-d")
        self.assertEqual(st, 201)
        self.s3.request("POST", "/deployments/d3/scans", SCANNER, {"day": HIGHEST, "packages": [
            {"ecosystem": "heron", "package": "libz", "version": "1.0"}, {"ecosystem": "heron", "package": "api", "version": "1.0"}]}, key="i2-e")
        _, ex = self.s3.request("GET", "/exposures?deployment_id=d3", OPS)
        self.assertEqual([(e["advisory_id"], e["via"]) for e in ex["exposures"]], [("H1", ["api"])])

    def test_I3_completed_responses_are_repeated_exactly(self):
        self.assertGreaterEqual(len(self.rec), 19)
        for name, method, path, token, body, key, status, resp in self.rec:
            with self.subTest(request=name):
                st, got = self.s3.request(method, path, token, body, key=key)
                self.assertEqual(st, status)
                self.assertEqual(got, resp)
                self.assertFalse(contains_key(got, "requires") or contains_key(got, "via")
                                 or contains_key(got, "accepted_until")
                                 or contains_key(got, "amended_day") or contains_key(got, "withdrawn_day"))

    def test_I3_same_key_other_body_is_reuse(self):
        _, _, path, token, body, key, _, _ = next(r for r in self.rec if r[0] == "rel-z1")
        st, got = self.s3.request("POST", path, token, dict(body, version="1.0.1"), key=key)
        self.assertEqual((st, got["error"]["code"]), (409, "idempotency_key_reuse"))
        st, got = self.s3.request("POST", path, token, dict(body, requires=[]), key=key)
        self.assertEqual((st, got["error"]["code"]), (409, "idempotency_key_reuse"))      # a different body, even by one field

    def test_I3_replays_survive_a_restart_after_import(self):
        srv = Server().start()
        try:
            self.assertEqual(srv.request("POST", "/_test/import", body=copy.deepcopy(self.doc), timeout=10)[0], 204)
            srv.kill()
            again = Server(srv.data_dir).start()
            try:
                for name in ("rel-z1", "plan-3", "stale", "yank", "freeze"):
                    _, method, path, token, body, key, status, resp = next(r for r in self.rec if r[0] == name)
                    self.assertEqual(again.request(method, path, token, body, key=key), (status, resp), name)
                self.assertEqual(again.request("GET", "/exposures?as_of=%d" % HIGHEST, OPS)[0], 200)
                self.assertEqual(again.request("GET", "/exposures?as_of=%d" % (HIGHEST - 1), OPS)[0], 422)
            finally:
                again.stop()
        finally:
            srv.own_dir = True
            srv.stop()

    def test_I4_as_of_below_the_imported_day_is_422_everywhere(self):
        for as_of in range(0, HIGHEST):
            for path in ("/exposures?as_of=%d", "/summary?as_of=%d", "/deployments/d1?as_of=%d", "/exposures?limit=5&as_of=%d"):
                with self.subTest(path=path % as_of):
                    st, body = self.s3.request("GET", path % as_of, OPS)
                    self.assertEqual((st, body["error"]["code"]), (422, "validation_failed"))

    def test_I4_as_of_at_the_imported_day_equals_the_plain_read(self):
        for path in ("/exposures?limit=500", "/summary", "/deployments/d1", "/deployments/d2", "/deployments/d3"):
            with self.subTest(path=path):
                plain = self.s3.request("GET", path, OPS)
                joiner = "&" if "?" in path else "?"
                self.assertEqual(self.s3.request("GET", "%s%sas_of=%d" % (path, joiner, HIGHEST), OPS), plain)

    def test_I4_as_of_above_the_highest_day_is_still_422(self):
        for as_of in (HIGHEST + 1, 1000):
            st, body = self.s3.request("GET", "/summary?as_of=%d" % as_of, OPS)
            self.assertEqual((st, body["error"]["code"]), (422, "validation_failed"))

    def test_I4_the_floor_stays_after_the_quarter_continues(self):
        st, _ = self.s3.request("POST", "/releases", FEED, {"package": "libq", "version": "1.0.0", "day": HIGHEST + 2}, key="i4-a")
        self.assertEqual(st, 201)
        self.assertEqual(self.s3.request("GET", "/summary?as_of=%d" % (HIGHEST + 2), OPS)[0], 200)
        self.assertEqual(self.s3.request("GET", "/summary?as_of=%d" % (HIGHEST + 1), OPS)[0], 200)
        self.assertEqual(self.s3.request("GET", "/summary?as_of=%d" % HIGHEST, OPS)[0], 200)
        self.assertEqual(self.s3.request("GET", "/summary?as_of=%d" % (HIGHEST - 1), OPS)[0], 422)

    def test_I4_history_after_the_import_is_kept(self):
        self.s3.request("POST", "/deployments/d1/scans", SCANNER, {"day": HIGHEST + 1, "packages": [
            {"package": "libz", "version": "1.2.0"}]}, key="i4-b")
        self.s3.request("POST", "/deployments/d1/changes", OPS, {"day": HIGHEST + 2, "criticality": 1}, key="i4-c")
        st, past = self.s3.request("GET", "/deployments/d1?as_of=%d" % HIGHEST, OPS)
        self.assertEqual(st, 200)
        self.assertEqual(past["deployment"]["last_scan_day"], HIGHEST)
        self.assertEqual(past["deployment"]["criticality"], 3)   # d1 never changed in the scenario
        st, mid = self.s3.request("GET", "/deployments/d1?as_of=%d" % (HIGHEST + 1), OPS)
        self.assertEqual((mid["deployment"]["last_scan_day"], mid["deployment"]["criticality"], len(mid["deployment"]["packages"])), (HIGHEST + 1, 3, 1))
        st, now = self.s3.request("GET", "/deployments/d1?as_of=%d" % (HIGHEST + 2), OPS)
        self.assertEqual(now["deployment"]["criticality"], 1)

    def test_I5_the_quarter_continues(self):
        st, body = self.s3.request("POST", "/releases", FEED, {"package": "libz", "version": "2.0.0", "day": 2}, key="i5-a")
        self.assertEqual((st, body["error"]["code"]), (409, "stale_time"))
        st, body = self.s3.request("POST", "/plans", OPS, {"day": 3, "slots": 1}, key="i5-b")
        self.assertEqual((st, body["error"]["code"]), (409, "stale_time"))              # day 3 is behind the highest day, 4
        self.assertEqual(self.s3.request("POST", "/plans", OPS, {"day": HIGHEST, "slots": 1}, key="i5-b2")[0], 201)
        st, body = self.s3.request("POST", "/plans", OPS, {"day": HIGHEST, "slots": 1}, key="i5-b3")
        self.assertEqual((st, body["error"]["code"]), (409, "already_planned"))
        st, body = self.s3.request("POST", "/yanks", FEED, {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": HIGHEST}, key="i5-c")
        self.assertEqual((st, body["error"]["code"]), (409, "already_yanked"))
        st, body = self.s3.request("POST", "/tokens", OPS, {"team_id": "t2", "token": T1, "day": HIGHEST}, key="i5-d")
        self.assertEqual((st, body["error"]["code"]), (409, "token_taken"))
        st, plan = self.s3.request("POST", "/plans", OPS, {"day": 7, "slots": 5}, key="i5-e")
        self.assertEqual(st, 201, plan)
        for u in plan["plan"]["upgrades"]:
            self.assertIn(u["ecosystem"], ("plain", "heron", "crane"))
            self.assertNotEqual((u["ecosystem"], u["package"], u["version"]), ("heron", "libz", "2.0"))     # yanked

    def test_I5_the_freeze_imported_still_holds(self):
        # d3 is frozen on days 5 and 6 and runs heron libz 1.0 (windows 0-6): a plan on day 5 has no upgrade of d3
        st, plan = self.s3.request("POST", "/plans", OPS, {"day": 5, "slots": 9}, key="i5-f")
        self.assertEqual(st, 201)
        self.assertNotIn("d3", {u["deployment_id"] for u in plan["plan"]["upgrades"]})

    def test_I5_follow_up_writes_answer_like_stage2(self):
        steps = [("POST", "/releases", FEED, {"ecosystem": "heron", "package": "libz", "version": "2.1", "day": 4}, "j1"),
                 ("POST", "/releases", FEED, {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 4}, "j2"),
                 ("POST", "/advisories", FEED, {"advisory_id": "A9", "ecosystem": "crane", "package": "app", "severity": 40, "likelihood": 1, "day": 4,
                                                "ranges": [{"introduced": "1.0", "fixed": "2.0"}]}, "j3"),
                 ("POST", "/freezes", OPS, {"deployment_id": "d2", "from": 4, "until": 9, "day": 4}, "j4"),
                 ("POST", "/deployments/d3/scans", SCANNER, {"day": 5, "packages": []}, "j5"),
                 ("POST", "/yanks", FEED, {"ecosystem": "heron", "package": "libz", "version": "2.1", "day": 5}, "j6")]
        for method, path, token, body, key in steps:
            with self.subTest(path=path, key=key):
                a, b = self.both(method, path, token, body, key)
                self.assertEqual(a[0], b[0])
                self.assertEqual(strip(b[1]), a[1])
        for path in ("/exposures?limit=500", "/summary", "/deployments/d3"):
            with self.subTest(read=path):
                a, b = self.both("GET", path, OPS)
                self.assertEqual(strip(b[1]), a[1])


class Rejected(ImportCase):
    def state(self):
        return [self.s3.request("GET", p, OPS) for p in ("/exposures?limit=500", "/summary", "/deployments/d1")]

    def test_I6_junk_is_422_and_changes_nothing(self):
        before = self.state()
        for junk in ({}, [], "x", None, 5, {"format": "exposure-export"}, {"format": "nope", "version": 1}, {"teams": [], "deployments": []}):
            with self.subTest(junk=junk):
                st, body = self.s3.request("POST", "/_test/import", body=junk, timeout=10)
                self.assertEqual((st, body["error"]["code"]), (422, "validation_failed"))
        self.assertEqual(self.state(), before)

    def test_I6_altered_and_truncated_stage2_exports_are_422(self):
        before = self.state()
        text = json.dumps(self.doc)
        for old, new in (('"severity": 75', '"severity": 76'), ('"1.2.0"', '"1.2.1"'), ('"m-1"', '"m-X"')):
            self.assertIn(old, text)
            with self.subTest(change=old):
                st, body = self.s3.request("POST", "/_test/import", raw=text.replace(old, new, 1).encode(), timeout=10)
                self.assertEqual((st, body["error"]["code"]), (422, "validation_failed"))
        st, body = self.s3.request("POST", "/_test/import", raw=text[: len(text) // 2].encode(), timeout=10)
        self.assertEqual((st, body["error"]["code"]), (422, "validation_failed"))
        self.assertEqual(self.state(), before)


class Own(unittest.TestCase):
    """I7: stage 3's own export carries requires and history."""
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

    def test_I7_round_trip_with_requires_history_yanks_and_freezes(self):
        s = self.srv
        rec = []

        def go(name, method, path, token, body, key, expect):
            st, resp = s.request(method, path, token, body, key=key)
            self.assertEqual(st, expect, (name, resp))
            rec.append((name, method, path, token, body, key, st, resp))

        def r(pkg, ver, reqs=(), eco=None, day=0):
            b = {"package": pkg, "version": ver, "day": day, "requires": [{"package": p, "range": {"introduced": i, "fixed": f}} for p, i, f in reqs]}
            if eco:
                b["ecosystem"] = eco
            return b
        go("r1", "POST", "/releases", FEED, r("libz", "1.0.0"), "o-1", 201)
        go("r2", "POST", "/releases", FEED, r("libz", "1.1.0"), "o-2", 201)
        go("r3", "POST", "/releases", FEED, r("api", "1.0.0", [("libz", None, "1.1.0")]), "o-3", 201)
        go("r4", "POST", "/releases", FEED, r("api", "2.0.0", [("libz", "1.1.0", None)], day=1), "o-4", 201)
        go("a1", "POST", "/advisories", FEED, {"advisory_id": "A1", "package": "libz", "severity": 80, "likelihood": 5, "day": 1,
                                               "ranges": [{"introduced": None, "fixed": "1.1.0"}]}, "o-5", 201)
        go("s1", "POST", "/deployments/d1/scans", SCANNER, {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}, {"package": "api", "version": "1.0.0"}]}, "o-6", 200)
        go("c1", "POST", "/deployments/d1/changes", OPS, {"day": 2, "criticality": 5}, "o-7", 200)
        go("x1", "POST", "/advisories/A1/exploited", FEED, {"day": 3}, "o-8", 200)
        go("s2", "POST", "/deployments/d1/scans", SCANNER, {"day": 4, "packages": [{"package": "libz", "version": "1.1.0"}, {"package": "api", "version": "2.0.0"}]}, "o-9", 200)
        go("y1", "POST", "/yanks", FEED, {"package": "api", "version": "1.0.0", "day": 4}, "o-10", 200)
        go("f1", "POST", "/freezes", OPS, {"deployment_id": "d2", "from": 6, "until": 8, "day": 4}, "o-11", 201)
        reads = {}
        for day in range(0, 5):
            for p in ("/exposures?limit=500&as_of=%d", "/summary?as_of=%d", "/deployments/d1?as_of=%d"):
                reads[p % day] = s.request("GET", p % day, OPS)
        reads["/exposures?limit=500"] = s.request("GET", "/exposures?limit=500", OPS)
        self.assertEqual(reads["/exposures?limit=500&as_of=1"][1]["exposures"][0]["via"], ["api"])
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
        # its own export is not subject to the stage-2 floor: history of its own export stays readable
        self.assertEqual(s.request("GET", "/summary?as_of=0", OPS)[0], 200)

    def test_I7_empty_round_trip(self):
        st, doc = self.srv.request("GET", "/_test/export", timeout=10)
        self.assertEqual(st, 200)
        self.assertEqual(self.srv.request("POST", "/_test/import", body=doc, timeout=10)[0], 204)
        self.assertEqual(self.srv.request("GET", "/summary", OPS)[0], 200)


if __name__ == "__main__":
    unittest.main()
