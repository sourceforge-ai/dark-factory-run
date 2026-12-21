"""Item E tests: stage 2 takes over the state of a stage-1 service (stage-2 spec "Upgrades", stage-1 §12/§13).

The documents are REAL: the frozen stage-1 service (../stage-1, started with `python -m app` in its own
directory) is driven through a scripted scenario and `GET /_test/export` is taken from it. The stage-2
service under test (this stage's `python -m app`) imports it with `POST /_test/import`.

Requirements covered
  E1  the import returns 204                                        (test_E1_*)
  E2  every package in it is plain: records carry "ecosystem": "plain" and nothing else changes
  E3  the state continues: highest day, one plan per day, tokens, duplicates, exploited days
  E4  a response completed before the export is repeated exactly as it was (status and body, no
      "ecosystem" field added), a reused key with another body is 409 idempotency_key_reuse
  E5  after the import the service behaves as the exporting one would have (differential check
      against the stage-1 service restored from the same document)
  E6  a document the service did not produce is 422 validation_failed and changes nothing
  E7  the stage-2 service's own export, with ecosystems, yanks and freezes, round-trips
"""
import copy
import json
import os
import subprocess
import sys
import time
import unittest

from tests.helpers import FEED, OPS, SCANNER, T1, T2, STAGE_DIR, WORLD, Server

STAGE1_DIR = os.path.join(os.path.dirname(STAGE_DIR), "stage-1")


class Stage1Server(Server):
    """The frozen stage-1 service."""

    def start(self, wait=20.0):
        from tests.helpers import free_port
        self.port = free_port()
        env = dict(os.environ, PORT=str(self.port), DATA_DIR=self.data_dir)
        self.proc = subprocess.Popen([sys.executable, "-m", "app"], cwd=STAGE1_DIR, env=env,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        end = time.time() + wait
        while time.time() < end:
            if self.proc.poll() is not None:
                raise RuntimeError("stage-1 server exited with %s" % self.proc.returncode)
            try:
                if self.request("GET", "/health", timeout=1)[0] == 200:
                    return self
            except OSError:
                pass
            time.sleep(0.05)
        self.kill()
        raise RuntimeError("stage-1 server not healthy in time")


def strip_eco(o):
    """Remove every "ecosystem" key (what stage 2 adds to stage-1 records) and an empty "requires" (stage 3)."""
    if isinstance(o, dict):
        return {k: strip_eco(v) for k, v in o.items() if k not in ("ecosystem", "via", "accepted_until", "amended_day", "withdrawn_day") and not (k == "requires" and v == [])}
    if isinstance(o, list):
        return [strip_eco(v) for v in o]
    return o


def ecosystems(o, out=None):
    out = [] if out is None else out
    if isinstance(o, dict):
        for k, v in o.items():
            if k == "ecosystem":
                out.append(v)
            ecosystems(v, out)
    elif isinstance(o, list):
        for v in o:
            ecosystems(v, out)
    return out


T1_NEW = "team1-new-tok"


def scenario(s1):
    """Drive a stage-1 service through a quarter's first days. Returns the recorded requests
    [(name, method, path, token, body, key, status, response)]."""
    rec = []

    def go(name, method, path, token, body, key, expect=None):
        st, resp = s1.request(method, path, token, body, key=key, timeout=5)
        if expect is not None:
            assert st == expect, "stage-1 %s gave %s %s, expected %s" % (name, st, resp, expect)
        rec.append((name, method, path, token, body, key, st, resp))
        return st, resp

    s1.reset()
    go("rel-z100", "POST", "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0}, "e-r1", 201)
    go("rel-z120", "POST", "/releases", FEED, {"package": "libz", "version": "1.2.0", "day": 0}, "e-r2", 201)
    go("adv-A1", "POST", "/advisories", FEED, {"advisory_id": "A1", "package": "libz", "severity": 75, "likelihood": 120, "day": 0,
                                               "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}]}, "e-a1", 201)
    go("rel-q100", "POST", "/releases", FEED, {"package": "libq", "version": "1.0.0", "day": 1}, "e-r3", 201)
    go("rel-q200", "POST", "/releases", FEED, {"package": "libq", "version": "2.0.0", "day": 1}, "e-r4", 201)
    go("adv-A2", "POST", "/advisories", FEED, {"advisory_id": "A2", "package": "libq", "severity": 95, "likelihood": 10, "day": 1,
                                               "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}]}, "e-a2", 201)
    go("scan-d1", "POST", "/deployments/d1/scans", SCANNER,
       {"day": 1, "packages": [{"package": "libq", "version": "1.0.0"}, {"package": "libz", "version": "1.0.0"}]}, "e-s1", 200)
    go("rel-z130", "POST", "/releases", FEED, {"package": "libz", "version": "1.3.0", "day": 2}, "e-r5", 201)
    go("adv-A3", "POST", "/advisories", FEED, {"advisory_id": "A3", "package": "libz", "severity": 30, "likelihood": 0, "day": 2,
                                               "ranges": [{"introduced": "1.2.0", "fixed": "1.3.0"}]}, "e-a3", 201)
    go("scan-d3", "POST", "/deployments/d3/scans", SCANNER, {"day": 2, "packages": [{"package": "libz", "version": "1.2.0"}]}, "e-s2", 200)
    go("token-t1", "POST", "/tokens", OPS, {"team_id": "t1", "token": T1_NEW, "day": 3}, "e-t1", 200)
    go("exploited-A1", "POST", "/advisories/A1/exploited", FEED, {"day": 3}, "e-x1", 200)
    go("change-d2", "POST", "/deployments/d2/changes", OPS, {"day": 3, "criticality": 5}, "e-c1", 200)
    go("plan-3", "POST", "/plans", OPS, {"day": 3, "slots": 2}, "e-p3", 201)
    # completed refusals that are stored (after the key check)
    go("stale", "POST", "/releases", FEED, {"package": "libz", "version": "9.9.9", "day": 1}, "e-stale", 409)
    go("replan-3", "POST", "/plans", OPS, {"day": 3, "slots": 9}, "e-p3b", 409)
    go("unknown-release", "POST", "/deployments/d2/scans", SCANNER, {"day": 3, "packages": [{"package": "libz", "version": "7.7.7"}]}, "e-s3", 409)
    go("dup-release", "POST", "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 3}, "e-r6", 409)
    return rec


class ImportCase(unittest.TestCase):
    s1 = None
    s2 = None
    boot_error = None
    rec = None
    doc = None

    @classmethod
    def setUpClass(cls):
        try:
            if not os.path.isdir(STAGE1_DIR):
                raise RuntimeError("frozen stage-1 directory missing: %s" % STAGE1_DIR)
            cls.s1 = Stage1Server().start()
            cls.rec = scenario(cls.s1)
            st, cls.doc = cls.s1.request("GET", "/_test/export", timeout=10)
            assert st == 200, "stage-1 export gave %s" % st
            cls.s2 = Server().start()
        except Exception as e:
            cls.boot_error = e

    @classmethod
    def tearDownClass(cls):
        for s in (cls.s1, cls.s2):
            if s:
                s.stop()

    def setUp(self):
        if self.boot_error:
            self.fail("setup failed: %s" % self.boot_error)
        st, _ = self.s2.request("POST", "/_test/reset", body=WORLD, timeout=10)      # clean slate, then import
        self.assertEqual(st, 204)
        self.assertEqual(self.s2.request("POST", "/_test/import", body=copy.deepcopy(self.doc), timeout=10)[0], 204)
        self.assertEqual(self.s1.request("POST", "/_test/import", body=copy.deepcopy(self.doc), timeout=10)[0], 204)

    # helpers
    def same(self, method, path, token, body=None, key=None):
        """Same request to the stage-1 service and the stage-2 service; returns both answers."""
        a = self.s1.request(method, path, token, body, key=key, timeout=5)
        b = self.s2.request(method, path, token, body, key=key, timeout=5)
        return a, b

    def assertSameModuloEco(self, method, path, token, body=None, key=None):
        a, b = self.same(method, path, token, body, key)
        self.assertEqual(a[0], b[0], (path, a, b))
        self.assertEqual(a[1], strip_eco(b[1]), (path, a, b))
        return a, b


class Import(ImportCase):
    def test_E1_import_of_stage1_export_is_204(self):
        st, _ = self.s2.request("POST", "/_test/import", body=copy.deepcopy(self.doc), timeout=10)
        self.assertEqual(st, 204)

    def test_E2_every_record_is_plain(self):
        for path in ("/exposures?limit=500", "/deployments/d1", "/deployments/d3", "/advisories/A1", "/advisories/A2"):
            st, body = self.s2.request("GET", path, OPS)
            self.assertEqual(st, 200, (path, body))
            ecos = ecosystems(body)
            self.assertTrue(ecos, "no ecosystem field in %s" % path)
            self.assertEqual(set(ecos), {"plain"}, path)

    def test_E2_exposures_equal_stage1_plus_ecosystem(self):
        st1, e1 = self.s1.request("GET", "/exposures?limit=500", OPS)
        st2, e2 = self.s2.request("GET", "/exposures?limit=500", OPS)
        self.assertEqual((st1, st2), (200, 200))
        self.assertGreaterEqual(len(e1["exposures"]), 3)
        self.assertEqual(strip_eco(e2), e1)
        for e in e2["exposures"]:
            self.assertEqual(e["ecosystem"], "plain")

    def test_E2_ecosystem_filter_after_import(self):
        _, all_ = self.s2.request("GET", "/exposures?limit=500", OPS)
        st, got = self.s2.request("GET", "/exposures?ecosystem=plain&limit=500", OPS)
        self.assertEqual((st, got), (200, all_))
        for eco in ("wren", "heron", "crane"):
            self.assertEqual(self.s2.request("GET", "/exposures?ecosystem=%s" % eco, OPS), (200, {"exposures": [], "has_more": False}))

    def test_E2_deployments_advisories_summary_unchanged(self):
        for path in ("/deployments/d1", "/deployments/d2", "/deployments/d3", "/advisories/A1", "/advisories/A2", "/advisories/A3", "/summary"):
            with self.subTest(path=path):
                self.assertSameModuloEco("GET", path, OPS)

    def test_E2_deployment_packages_keep_written_versions_and_order(self):
        _, d1 = self.s2.request("GET", "/deployments/d1", OPS)
        self.assertEqual(d1["deployment"]["packages"],
                         [{"ecosystem": "plain", "package": "libq", "version": "1.0.0"},
                          {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])
        self.assertEqual(d1["deployment"]["last_scan_day"], 1)

    def test_E2_a_plain_release_is_not_a_wren_one(self):
        # imported libz 1.0.0 is a plain release: scanning it as wren is an unknown release; as plain it is fine
        st, body = self.s2.request("POST", "/deployments/d2/scans", SCANNER,
                                   {"day": 3, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]}, key="e2-w")
        self.assertEqual((st, body["error"]["code"]), (409, "unknown_release"))
        st, body = self.s2.request("POST", "/deployments/d2/scans", SCANNER,
                                   {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]}, key="e2-p")
        self.assertEqual(st, 200)
        self.assertEqual(body["deployment"]["packages"], [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])

    def test_E3_highest_day_continues(self):
        st, body = self.s2.request("POST", "/releases", FEED, {"package": "libz", "version": "2.0.0", "day": 2}, key="e3-old")
        self.assertEqual((st, body["error"]["code"]), (409, "stale_time"))
        st, body = self.s2.request("POST", "/releases", FEED, {"package": "libz", "version": "2.0.0", "day": 3}, key="e3-now")
        self.assertEqual(st, 201)
        self.assertEqual(body["release"]["ecosystem"], "plain")

    def test_E3_one_plan_per_day_continues(self):
        st, body = self.s2.request("POST", "/plans", OPS, {"day": 3, "slots": 1}, key="e3-p3")
        self.assertEqual((st, body["error"]["code"]), (409, "already_planned"))
        st, body = self.s2.request("POST", "/plans", OPS, {"day": 4, "slots": 5}, key="e3-p4")
        self.assertEqual(st, 201, body)
        self.assertEqual(body["plan"]["day"], 4)
        for u in body["plan"]["upgrades"]:
            self.assertEqual(u["ecosystem"], "plain")
            self.assertEqual(set(u), {"deployment_id", "ecosystem", "package", "version"})

    def test_E3_tokens_continue(self):
        self.assertEqual(self.s2.request("GET", "/deployments/d1", T1_NEW)[0], 200)
        self.assertEqual(self.s2.request("GET", "/deployments/d1", T1)[0], 401)
        st, body = self.s2.request("POST", "/tokens", OPS, {"team_id": "t2", "token": T1, "day": 4}, key="e3-tk")
        self.assertEqual((st, body["error"]["code"]), (409, "token_taken"))

    def test_E3_duplicates_and_exploited_state_continue(self):
        st, body = self.s2.request("POST", "/releases", FEED, {"package": "libz", "version": "1.2.0", "day": 3}, key="e3-d1")
        self.assertEqual((st, body["error"]["code"]), (409, "already_released"))
        st, body = self.s2.request("POST", "/advisories", FEED, {"advisory_id": "A1", "package": "libz", "severity": 1, "likelihood": 1,
                                                                 "day": 3, "ranges": [{"introduced": None, "fixed": None}]}, key="e3-d2")
        self.assertEqual((st, body["error"]["code"]), (409, "already_exists"))
        st, body = self.s2.request("POST", "/advisories/A1/exploited", FEED, {"day": 4}, key="e3-d3")
        self.assertEqual((st, body["error"]["code"]), (409, "already_exploited"))
        _, adv = self.s2.request("GET", "/advisories/A1", OPS)
        self.assertEqual(adv["advisory"]["exploited_day"], 3)

    def test_E3_same_version_rule_applies_to_imported_releases_in_plain(self):
        st, body = self.s2.request("POST", "/releases", FEED, {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 3}, key="e3-s")
        self.assertEqual((st, body["error"]["code"]), (409, "already_released"))
        st, body = self.s2.request("POST", "/releases", FEED, {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 3}, key="e3-w")
        self.assertEqual(st, 201)       # libz in wren is another package

    def test_E4_completed_responses_are_repeated_exactly(self):
        self.assertGreaterEqual(len(self.rec), 17)
        for name, method, path, token, body, key, status, resp in self.rec:
            with self.subTest(request=name):
                st, got = self.s2.request(method, path, token, body, key=key)
                self.assertEqual(st, status)
                self.assertEqual(got, resp, "replayed body differs from the original")
                self.assertNotIn("ecosystem", json.dumps(got))

    def test_E4_replay_is_exact_even_for_refusals_stored_before_the_export(self):
        for name in ("stale", "replan-3", "unknown-release", "dup-release"):
            _, method, path, token, body, key, status, resp = next(r for r in self.rec if r[0] == name)
            st, got = self.s2.request(method, path, token, body, key=key)
            self.assertEqual((st, got), (status, resp), name)

    def test_E4_replays_change_nothing(self):
        before = self.s2.request("GET", "/exposures?limit=500", OPS)
        summary = self.s2.request("GET", "/summary", OPS)
        for _, method, path, token, body, key, _, _ in self.rec:
            self.s2.request(method, path, token, body, key=key)
        self.assertEqual(self.s2.request("GET", "/exposures?limit=500", OPS), before)
        self.assertEqual(self.s2.request("GET", "/summary", OPS), summary)
        self.assertEqual(self.s2.request("GET", "/deployments/d1", OPS)[1]["deployment"]["last_scan_day"], 1)

    def test_E4_same_key_other_body_is_reuse(self):
        _, _, path, token, body, key, _, _ = next(r for r in self.rec if r[0] == "rel-z100")
        other = dict(body, version="1.0.1")
        st, got = self.s2.request("POST", path, token, other, key=key)
        self.assertEqual((st, got["error"]["code"]), (409, "idempotency_key_reuse"))
        self.assertEqual(self.s2.request("POST", "/releases", FEED, body, key=key)[0], 201)       # original body still repeats

    def test_E4_same_key_other_path_is_reuse(self):
        _, _, path, token, body, key, _, _ = next(r for r in self.rec if r[0] == "rel-z100")
        st, got = self.s2.request("POST", "/advisories", FEED, {"advisory_id": "A9", "package": "libz", "severity": 1, "likelihood": 1, "day": 3,
                                                                "ranges": [{"introduced": None, "fixed": "1.0.0"}]}, key=key)
        self.assertEqual((st, got["error"]["code"]), (409, "idempotency_key_reuse"))

    def test_E4_replay_survives_a_restart_after_import(self):
        srv = Server().start()
        try:
            self.assertEqual(srv.request("POST", "/_test/import", body=copy.deepcopy(self.doc), timeout=10)[0], 204)
            srv.kill()
            srv2 = Server(srv.data_dir).start()
            try:
                for name in ("rel-z100", "plan-3", "stale", "token-t1"):
                    _, method, path, token, body, key, status, resp = next(r for r in self.rec if r[0] == name)
                    st, got = srv2.request(method, path, token, body, key=key)
                    self.assertEqual((st, got), (status, resp), name)
                self.assertEqual(srv2.request("GET", "/deployments/d1", T1_NEW)[0], 200)
            finally:
                srv2.stop()
        finally:
            srv.own_dir = True
            srv.stop()

    # E5: the importing service behaves like the exporting one
    def test_E5_follow_up_writes_answer_like_stage1(self):
        steps = [
            ("POST", "/releases", FEED, {"package": "libq", "version": "2.1.0", "day": 4}, "f1"),
            ("POST", "/releases", FEED, {"package": "libq", "version": "2.1.0", "day": 4}, "f2"),
            ("POST", "/advisories", FEED, {"advisory_id": "A4", "package": "libq", "severity": 50, "likelihood": 5, "day": 4,
                                           "ranges": [{"introduced": "2.0.0", "fixed": "2.1.0"}]}, "f3"),
            ("POST", "/deployments/d1/scans", SCANNER, {"day": 4, "packages": [{"package": "libq", "version": "2.0.0"}]}, "f4"),
            ("POST", "/deployments/d1/changes", OPS, {"day": 4, "windows": [4, 5]}, "f5"),
            ("POST", "/advisories/A4/exploited", FEED, {"day": 5}, "f6"),
            ("POST", "/deployments/d3/scans", SCANNER, {"day": 5, "packages": []}, "f7"),
            ("POST", "/releases", FEED, {"package": "libq", "version": "0.1.0", "day": 2}, "f8"),
        ]
        for method, path, token, body, key in steps:
            with self.subTest(path=path, key=key):
                self.assertSameModuloEco(method, path, token, body, key)
        for path in ("/exposures?limit=500", "/summary", "/deployments/d1", "/deployments/d3", "/advisories/A4", "/exposures?deployment_id=d1"):
            with self.subTest(read=path):
                self.assertSameModuloEco("GET", path, OPS)

    def test_E5_reads_by_a_team_answer_like_stage1(self):
        for path in ("/deployments/d1", "/deployments/d3", "/exposures?limit=2", "/exposures?deployment_id=d3"):
            with self.subTest(path=path):
                self.assertSameModuloEco("GET", path, T1_NEW)

    def test_E5_error_order_is_unchanged(self):
        cases = [("POST", "/releases", None, {"package": "libz", "version": "1.0.0", "day": 3}, "g1"),
                 ("POST", "/releases", T1_NEW, {"package": "libz", "version": "1.0.0", "day": 3}, "g2"),
                 ("POST", "/releases", FEED, {"package": "libz", "version": "x", "day": 3}, "g3"),
                 ("POST", "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 3}, None),
                 ("GET", "/deployments/zz", OPS, None, None)]
        for method, path, token, body, key in cases:
            with self.subTest(path=path, key=key):
                a, b = self.same(method, path, token, body, key)
                self.assertEqual(a[0], b[0])
                self.assertEqual(a[1], b[1])


class Rejected(ImportCase):
    def state(self):
        return (self.s2.request("GET", "/exposures?limit=500", OPS), self.s2.request("GET", "/summary", OPS),
                self.s2.request("GET", "/deployments/d1", OPS))

    def test_E6_documents_the_service_did_not_produce_are_422_and_change_nothing(self):
        before = self.state()
        for junk in ({}, [], "x", None, 5, {"format": "exposure-export"}, {"format": "nope", "version": 1},
                     {"teams": [], "deployments": []}, {"format": "exposure-export", "version": 99, "snap": {}}):
            with self.subTest(junk=junk):
                st, body = self.s2.request("POST", "/_test/import", body=junk, timeout=10)
                self.assertEqual((st, body["error"]["code"]), (422, "validation_failed"))
        self.assertEqual(self.state(), before)

    def test_E6_unparseable_body_is_422(self):
        before = self.state()
        st, body = self.s2.request("POST", "/_test/import", raw=b"{not json", timeout=10)
        self.assertEqual((st, body["error"]["code"]), (422, "validation_failed"))
        self.assertEqual(self.state(), before)

    def test_E6_altered_stage1_export_is_422_and_changes_nothing(self):
        before = self.state()
        text = json.dumps(self.doc)
        for old, new in (('"severity": 75', '"severity": 76'), ('"1.2.0"', '"1.2.1"'), ('"e-r1"', '"e-rX"')):
            if old not in text:
                continue
            with self.subTest(change=old):
                st, body = self.s2.request("POST", "/_test/import", raw=text.replace(old, new, 1).encode(), timeout=10)
                self.assertEqual((st, body["error"]["code"]), (422, "validation_failed"))
        self.assertEqual(self.state(), before)

    def test_E6_truncated_stage1_export_is_422(self):
        before = self.state()
        text = json.dumps(self.doc)
        st, body = self.s2.request("POST", "/_test/import", raw=text[: len(text) // 2].encode(), timeout=10)
        self.assertEqual((st, body["error"]["code"]), (422, "validation_failed"))
        self.assertEqual(self.state(), before)


class Own(unittest.TestCase):
    """E7: the stage-2 service's own export, carrying ecosystems, yanks and freezes, restores them."""
    srv = None
    boot_error = None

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

    def test_E7_export_import_round_trip_with_ecosystems_yanks_freezes(self):
        s = self.srv
        rec = []

        def go(name, method, path, token, body, key, expect):
            st, resp = s.request(method, path, token, body, key=key)
            self.assertEqual(st, expect, (name, resp))
            rec.append((name, method, path, token, body, key, st, resp))

        go("rel-h1", "POST", "/releases", FEED, {"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 0}, "o-1", 201)
        go("rel-h2", "POST", "/releases", FEED, {"ecosystem": "heron", "package": "libz", "version": "2.0rc1", "day": 0}, "o-2", 201)
        go("rel-h3", "POST", "/releases", FEED, {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0}, "o-3", 201)
        go("rel-c1", "POST", "/releases", FEED, {"ecosystem": "crane", "package": "libz", "version": "1.0-1", "day": 0}, "o-4", 201)
        go("rel-c2", "POST", "/releases", FEED, {"ecosystem": "crane", "package": "libz", "version": "1.1~rc1", "day": 0}, "o-5", 201)
        go("rel-w1", "POST", "/releases", FEED, {"ecosystem": "wren", "package": "libw", "version": "1.0.0", "day": 0}, "o-6", 201)
        go("rel-w2", "POST", "/releases", FEED, {"ecosystem": "wren", "package": "libw", "version": "2.0.0-rc.1", "day": 0}, "o-7", 201)
        go("adv-h", "POST", "/advisories", FEED, {"advisory_id": "H1", "ecosystem": "heron", "package": "libz", "severity": 80, "likelihood": 1,
                                                  "day": 0, "ranges": [{"introduced": None, "fixed": "2.0"}]}, "o-8", 201)
        go("scan-d1", "POST", "/deployments/d1/scans", SCANNER,
           {"day": 1, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}, {"ecosystem": "crane", "package": "libz", "version": "1.0-1"},
                                   {"ecosystem": "wren", "package": "libw", "version": "1.0.0"}]}, "o-9", 200)
        go("yank", "POST", "/yanks", FEED, {"ecosystem": "heron", "package": "libz", "version": "2.0rc1", "day": 1}, "o-10", 200)
        go("freeze", "POST", "/freezes", OPS, {"deployment_id": "d2", "from": 3, "until": 5, "day": 1}, "o-11", 201)
        go("yank-dup", "POST", "/yanks", FEED, {"ecosystem": "heron", "package": "libz", "version": "2.0rc1", "day": 1}, "o-12", 409)
        go("plan", "POST", "/plans", OPS, {"day": 3, "slots": 3}, "o-13", 201)
        st, doc = s.request("GET", "/_test/export", timeout=10)
        self.assertEqual(st, 200)
        reads = {p: s.request("GET", p, OPS) for p in ("/exposures?limit=500", "/summary", "/deployments/d1", "/advisories/H1")}
        s.reset()
        self.assertEqual(s.request("GET", "/exposures", OPS), (200, {"exposures": [], "has_more": False}))
        self.assertEqual(s.request("POST", "/_test/import", body=doc, timeout=10)[0], 204)
        for p, want in reads.items():
            self.assertEqual(s.request("GET", p, OPS), want, p)
        for name, method, path, token, body, key, status, resp in rec:
            with self.subTest(replay=name):
                self.assertEqual(s.request(method, path, token, body, key=key), (status, resp))
        # yanks and freezes still hold after the import
        st, body = s.request("POST", "/yanks", FEED, {"ecosystem": "heron", "package": "libz", "version": "2.0rc1", "day": 3}, key="o-new1")
        self.assertEqual((st, body["error"]["code"]), (409, "already_yanked"))
        st, body = s.request("POST", "/plans", OPS, {"day": 3, "slots": 3}, key="o-new2")
        self.assertEqual((st, body["error"]["code"]), (409, "already_planned"))
        st, plan = s.request("POST", "/plans", OPS, {"day": 4, "slots": 5}, key="o-new3")
        self.assertEqual(st, 201)
        for u in plan["plan"]["upgrades"]:
            self.assertNotEqual((u["ecosystem"], u["package"], u["version"]), ("heron", "libz", "2.0rc1"))
            self.assertNotEqual(u["deployment_id"], "d2")      # frozen days 3-5

    def test_E7_empty_state_round_trip(self):
        st, doc = self.srv.request("GET", "/_test/export", timeout=10)
        self.assertEqual(st, 200)
        self.assertEqual(self.srv.request("POST", "/_test/import", body=doc, timeout=10)[0], 204)
        self.assertEqual(self.srv.request("GET", "/summary", OPS)[0], 200)


if __name__ == "__main__":
    unittest.main()
