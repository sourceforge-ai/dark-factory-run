"""R9 time limits at full data volume (slow; run separately):  python -m unittest tests.test_http_load

20 teams, 300 deployments, 100 packages, 3000 releases, 600 advisories, 30 packages per deployment, many open exposures.
Every request must answer within 1 s, import within 10 s, export within 1 s, restart healthy within 60 s.
Steps run in numbered order because they share one loaded server and the day only moves forward.
"""
import random
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

from tests.helpers import FEED, OPS, SCANNER, WORLD, Server

TEAMS = ["t%02d" % i for i in range(20)]
DEPS = ["d%03d" % i for i in range(300)]
PKGS = ["p%03d" % i for i in range(100)]
VERSIONS = ["%d.%d.0" % (m, n) for m in (1, 2, 3) for n in range(10)]      # 30 per package -> 3000 releases
ONE_SECOND = 1.0


def world():
    return {"teams": [{"team_id": t, "token": "tok-" + t} for t in TEAMS],
            "deployments": [{"deployment_id": d, "team_id": TEAMS[i % 20], "criticality": 1 + i % 5, "windows": list(range(7))}
                            for i, d in enumerate(DEPS)],
            "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS}


class Load(unittest.TestCase):
    srv = None
    boot_error = None

    @classmethod
    def setUpClass(cls):
        try:
            cls.srv = Server().start()
            cls.srv.reset(world())
            cls.build()
        except Exception as e:      # reported by each test
            cls.boot_error = e

    @classmethod
    def build(cls):
        rnd = random.Random(5)
        srv = cls.srv
        calls = []
        n = [0]

        def post(path, tok, body):
            n[0] += 1
            key = "load-%d" % n[0]
            return lambda: srv.request("POST", path, tok, body, key=key, timeout=30)
        for p in PKGS:
            for v in VERSIONS:
                calls.append(post("/releases", FEED, {"package": p, "version": v, "day": 0}))
        with ThreadPoolExecutor(20) as ex:
            res = list(ex.map(lambda f: f(), calls))
        assert all(r[0] == 201 for r in res), [r for r in res if r[0] != 201][:3]
        calls = []
        cls.running = {}
        for d in DEPS:
            pk = rnd.sample(PKGS, 30)
            cls.running[d] = {p: "1.%d.0" % rnd.randint(0, 9) for p in pk}
            calls.append(post("/deployments/%s/scans" % d, SCANNER, {"day": 0, "packages": [{"package": p, "version": v} for p, v in sorted(cls.running[d].items())]}))
        with ThreadPoolExecutor(20) as ex:
            res = list(ex.map(lambda f: f(), calls))
        assert all(r[0] == 200 for r in res), [r for r in res if r[0] != 200][:3]
        calls = []
        for i in range(600):
            calls.append(post("/advisories", FEED, {"advisory_id": "A%03d" % i, "package": rnd.choice(PKGS), "severity": rnd.randint(0, 100),
                                                    "likelihood": rnd.randint(0, 1000), "day": 0,
                                                    "ranges": [{"introduced": None, "fixed": "1.%d.0" % rnd.randint(1, 9)}]}))
        with ThreadPoolExecutor(20) as ex:
            res = list(ex.map(lambda f: f(), calls))
        assert all(r[0] == 201 for r in res), [r for r in res if r[0] != 201][:3]

    @classmethod
    def tearDownClass(cls):
        if cls.srv:
            cls.srv.stop()

    def setUp(self):
        if self.boot_error:
            self.fail("could not load the service: %r" % (self.boot_error,))

    def timed(self, method, path, tok, body=None, key=None, limit=ONE_SECOND, expect=(200, 201)):
        t0 = time.time()
        st, resp = self.srv.request(method, path, tok, body, key=key, timeout=15)
        dt = time.time() - t0
        self.assertIn(st, expect, (path, st, resp))
        self.assertLess(dt, limit, "%s %s took %.2fs" % (method, path, dt))
        return resp

    def test_1_reads_under_one_second(self):
        first = self.timed("GET", "/exposures?limit=500", OPS)
        self.assertEqual(len(first["exposures"]), 500)
        self.assertTrue(first["has_more"])
        late = self.timed("GET", "/exposures?limit=500&after=d250/A000", OPS)
        self.assertTrue(all(e["deployment_id"] > "d250" or (e["deployment_id"] == "d250" and e["advisory_id"] > "A000") for e in late["exposures"]))
        self.timed("GET", "/exposures?limit=500&deployment_id=d123", OPS)
        self.timed("GET", "/exposures", "tok-t03")
        s = self.timed("GET", "/summary", OPS)
        self.assertGreater(s["open_exposures"], 1000)
        self.timed("GET", "/deployments/d007", OPS)
        self.timed("GET", "/advisories/A042", OPS)
        type(self).summary_before = s

    def test_2_writes_under_one_second(self):
        plan = self.timed("POST", "/plans", OPS, {"day": 7, "slots": 1000}, key="plan-7")
        self.assertEqual(len(plan["plan"]["upgrades"]), 1000)
        pk = sorted(self.running["d010"])[:30]
        self.timed("POST", "/deployments/d010/scans", SCANNER,
                   {"day": 8, "packages": [{"package": p, "version": "3.9.0"} for p in pk]}, key="scan-big")
        # an advisory that hits many deployments (p000 is run by ~90 of them at some 1.x version)
        a = self.timed("POST", "/advisories", FEED, {"advisory_id": "BIG", "package": PKGS[0], "severity": 95, "likelihood": 1, "day": 8,
                                                     "ranges": [{"introduced": None, "fixed": None}]}, key="adv-big")
        self.assertEqual(a["advisory"]["advisory_id"], "BIG")
        self.timed("POST", "/advisories/BIG/exploited", FEED, {"day": 8}, key="exp-big")
        self.timed("POST", "/deployments/d011/changes", OPS, {"day": 8, "criticality": 5}, key="chg")
        self.timed("POST", "/tokens", OPS, {"team_id": "t01", "token": "fresh", "day": 8}, key="tok")
        self.timed("GET", "/summary", OPS)

    def test_3_fifty_concurrent_mixed_requests(self):
        results = [None] * 50

        def work(i):
            t0 = time.time()
            kind = i % 5
            if kind == 0:
                r = self.srv.request("GET", "/exposures?limit=500", OPS, timeout=15)
            elif kind == 1:
                r = self.srv.request("GET", "/summary", OPS, timeout=15)
            elif kind == 2:
                r = self.srv.request("POST", "/deployments/d%03d/scans" % (20 + i), SCANNER,
                                     {"day": 9, "packages": [{"package": "p001", "version": "1.1.0"}]}, key="cc-%d" % i, timeout=15)
            elif kind == 3:
                r = self.srv.request("POST", "/releases", FEED, {"package": "pnew%d" % i, "version": "1.0.0", "day": 9}, key="cr-%d" % i, timeout=15)
            else:
                r = self.srv.request("GET", "/deployments/d%03d" % i, OPS, timeout=15)
            results[i] = (r[0], time.time() - t0)
        ts = [threading.Thread(target=work, args=(i,)) for i in range(50)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(30)
        for i, r in enumerate(results):
            self.assertIsNotNone(r, "request %d never finished" % i)
            self.assertIn(r[0], (200, 201), (i, r))
            self.assertLess(r[1], ONE_SECOND, "request %d took %.2fs under 50 concurrent" % (i, r[1]))

    def test_4_export_import_and_restart(self):
        summary = self.timed("GET", "/summary", OPS)
        t0 = time.time()
        st, doc = self.srv.request("GET", "/_test/export", timeout=15)
        self.assertEqual(st, 200)
        self.assertLess(time.time() - t0, ONE_SECOND, "export must fit the 1 s request limit")
        self.srv.reset(world())
        t0 = time.time()
        st, _ = self.srv.request("POST", "/_test/import", body=doc, timeout=30)
        self.assertEqual(st, 204)
        self.assertLess(time.time() - t0, 10.0, "import over 10 s")
        self.assertEqual(self.timed("GET", "/summary", OPS), summary)
        exposures = self.timed("GET", "/exposures?limit=500", OPS)
        self.srv.kill()
        t0 = time.time()
        type(self).srv = Server(self.srv.data_dir).start(wait=60)
        self.assertLess(time.time() - t0, 60.0)
        self.assertEqual(self.timed("GET", "/summary", OPS), summary)
        self.assertEqual(self.timed("GET", "/exposures?limit=500", OPS), exposures)
        self.timed("POST", "/plans", OPS, {"day": 14, "slots": 1000}, key="plan-14")


    def test_5_restart_with_many_plans_stays_within_the_limit(self):
        """R9: a restart replays the whole history; 120 plans over ~26k open exposures must not dominate the 60 s budget."""
        first = None
        for day in range(15, 135):
            r = self.srv.request("POST", "/plans", OPS, {"day": day, "slots": 1000}, key="bulk-plan-%d" % day, timeout=15)
            self.assertEqual(r[0], 201, r)
            first = first or r
        summary = self.timed("GET", "/summary", OPS)
        self.srv.kill()
        t0 = time.time()
        type(self).srv = Server(self.srv.data_dir).start(wait=60)
        took = time.time() - t0
        self.assertLess(took, 30.0, "restart took %.1fs with 120 plans in the history" % took)
        self.assertEqual(self.timed("GET", "/summary", OPS), summary)
        self.assertEqual(self.srv.request("POST", "/plans", OPS, {"day": 15, "slots": 1000}, key="bulk-plan-15", timeout=15), first)


if __name__ == "__main__":
    unittest.main()
