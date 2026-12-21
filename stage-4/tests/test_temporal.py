"""K2/K3 tests: exposures by moment, late scans, amendments, withdrawals, `since`, `known` (stage-4 spec).

Two kinds of test:
  * Differential: a small reference MODEL (below) replays the ordered log of accepted requests and predicts, for random
    scripts, the status of every request and the answers of GET /exposures, /summary and /deployments/{id}, live, with
    `as_of` d and with `known` k. The model is written from the spec text:
      - moments are (day, acceptance order); a deployment runs the last scan up to a moment; an advisory has the ranges
        and severity of its last amendment up to a moment, covers nothing before its publication or after withdrawal;
      - an exposure runs from the moment it starts to hold until it stops; opened_day = day of its first moment;
        a stop and a new start is a NEW exposure;
      - fix_by = opened_day + days(severity on the day read) (§9: >=90 7, >=70 30, >=40 90, else 180);
      - exploited = exploited_day <= day read, where exploited_day is `since` (or the flag's day) of a flag request that
        was accepted (within the `known` prefix when known is given), whatever its own `day` (ASSUMPTION A1: the flag's
        own day does not hide it from an earlier as_of, because a flag with `since` restates the past);
      - `known` k: only requests accepted before the first accepted request with day > k are replayed.
    Compared fields of an exposure: deployment_id, advisory_id, ecosystem, package, version, via, opened_day, fix_by,
    exploited, overdue (accepted_until and anything else is not looked at).
  * Hand-made cases for each rule the lead listed, written with explicit expected values.
  * A full-volume timing test (300 deployments x 30 packages, 180 days, late scans, 50 concurrent reads each < 1 s).

The differential tests start in two modes: STAGE3 scripts (no late scan, no amendment, no withdrawal, no since, no known)
which the stage-3 service passes too (this validates the model), and FULL scripts (everything).
"""
import json
import random
import threading
import time
import unittest

from tests.helpers import FEED, OPS, SCANNER, T1, Server, ServerCase

FLAG_ANYTIME = True      # assumption A1 (see the header): a flag restates the past whatever its own day
PKGS = ["pa", "pb", "pc", "pd"]
VERS = ["1.0.0", "1.1.0", "1.2.0", "1.3.0", "2.0.0"]


def ver(v):
    return tuple(int(x) for x in v.split("."))


def inside(v, ranges):
    return any((r["introduced"] is None or ver(v) >= ver(r["introduced"])) and
               (r["fixed"] is None or ver(v) < ver(r["fixed"])) for r in ranges)


def fix_days(sev):
    return 7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180


class Model:
    def __init__(self, deps):
        self.deps = deps                       # {id: (criticality, windows)}
        self.events = []
        self.seq = 0
        self.high = 0
        self.releases = {}                     # pkg -> {version: requires names}
        self.adv = {}                          # id -> {published, withdrawn, exploited}

    # ---- acceptance: returns the expected HTTP status
    def submit(self, kind, body):
        day = body["day"]
        late_ok = kind == "scan" and day >= self.high - 14
        if kind == "release":
            if day < self.high:
                return 409
            if body["version"] in self.releases.get(body["package"], {}):
                return 409
        elif kind == "advisory":
            if day < self.high:
                return 409
            if body["advisory_id"] in self.adv:
                return 409
        elif kind in ("amend", "withdraw", "flag"):
            a = self.adv.get(body["id"])
            if a is None:
                return 404
            if day < self.high:
                return 409
            if a["withdrawn"]:
                return 409
            if kind == "flag":
                if a["exploited"]:
                    return 409
                if body.get("since") is not None and body["since"] < a["published"]:
                    return 409
        elif kind == "scan":
            if not late_ok:
                return 409
            for p in body["packages"]:
                if p["version"] not in self.releases.get(p["package"], {}):
                    return 409
        elif kind == "change":
            if day < self.high:
                return 409
        self.seq += 1
        ev = dict(body, kind=kind, seq=self.seq)
        self.events.append(ev)
        self.high = max(self.high, day)
        if kind == "release":
            self.releases.setdefault(body["package"], {})[body["version"]] = [r["package"] for r in body["requires"]]
        elif kind == "advisory":
            self.adv[body["advisory_id"]] = {"published": day, "withdrawn": False, "exploited": False}
        elif kind == "withdraw":
            self.adv[body["id"]]["withdrawn"] = True
        elif kind == "flag":
            self.adv[body["id"]]["exploited"] = True
        return 200 if kind in ("amend", "withdraw", "flag", "scan", "change") else 201

    # ---- reading
    def prefix(self, known):
        if known is None:
            return self.events
        for e in self.events:
            if e["day"] > known:
                return [x for x in self.events if x["seq"] < e["seq"]]
        return self.events

    def replay(self, as_of, known=None):
        pre = self.prefix(known)
        exploited_day = {}
        for e in pre:
            if e["kind"] == "flag" and (FLAG_ANYTIME or e["day"] <= as_of):
                exploited_day[e["id"]] = e["since"] if e.get("since") is not None else e["day"]
        crit = {d: c for d, (c, w) in self.deps.items()}
        wins = {d: list(w) for d, (c, w) in self.deps.items()}
        run = {}
        last_scan = {}
        adv = {}
        start = {}
        for e in sorted((e for e in pre if e["day"] <= as_of), key=lambda e: (e["day"], e["seq"])):
            k = e["kind"]
            if k == "scan":
                run[e["deployment_id"]] = {p["package"]: p["version"] for p in e["packages"]}
                last_scan[e["deployment_id"]] = e["day"]
            elif k == "change":
                if "criticality" in e:
                    crit[e["deployment_id"]] = e["criticality"]
                if "windows" in e:
                    wins[e["deployment_id"]] = list(e["windows"])
            elif k == "advisory":
                adv[e["advisory_id"]] = {"package": e["package"], "ranges": e["ranges"], "severity": e["severity"], "withdrawn": False}
            elif k == "amend":
                a = adv[e["id"]]
                if "ranges" in e:
                    a["ranges"] = e["ranges"]
                if "severity" in e:
                    a["severity"] = e["severity"]
            elif k == "withdraw":
                adv[e["id"]]["withdrawn"] = True
            else:
                continue
            now = set()
            for d, pk in run.items():
                for aid, a in adv.items():
                    if not a["withdrawn"] and a["package"] in pk and inside(pk[a["package"]], a["ranges"]):
                        now.add((d, aid))
            for key in list(start):
                if key not in now:
                    del start[key]
            for key in now:
                start.setdefault(key, e["day"])
        out = []
        for (d, aid) in sorted(start):
            a = adv[aid]
            fb = start[(d, aid)] + fix_days(a["severity"])
            ex = exploited_day.get(aid) is not None and exploited_day[aid] <= as_of
            out.append({"deployment_id": d, "advisory_id": aid, "ecosystem": "plain", "package": a["package"],
                        "version": run[d][a["package"]], "via": self.via(run[d], a["package"]), "opened_day": start[(d, aid)],
                        "fix_by": fb, "exploited": ex, "overdue": as_of > fb,
                        "_w": crit[d] * a["severity"] * (10 if ex else 1) * (5 if as_of > fb else 1)})
        deployments = {}
        for d in self.deps:
            pk = run.get(d, {})
            deployments[d] = {"deployment_id": d, "criticality": crit[d], "windows": wins[d],
                              "packages": [{"ecosystem": "plain", "package": p, "version": v} for p, v in sorted(pk.items())],
                              "last_scan_day": last_scan.get(d)}
        return out, deployments

    def via(self, pk, target):
        edges = {p: [q for q in self.releases[p][v] if q in pk] for p, v in pk.items()}
        required = {q for qs in edges.values() for q in qs}
        res = []
        for t in sorted(p for p in pk if p not in required):
            seen, stack = set(), [t]
            while stack:
                x = stack.pop()
                if x not in seen:
                    seen.add(x)
                    stack += edges[x]
            if target in seen:
                res.append(t)
        return res

    def summary(self, as_of, known=None):
        ex, _ = self.replay(as_of, known)
        return {"day": as_of, "open_exposures": len(ex), "overdue": sum(e["overdue"] for e in ex),
                "exploited_open": sum(e["exploited"] for e in ex), "risk": sum(e["_w"] for e in ex)}


EX_KEYS = ("deployment_id", "advisory_id", "ecosystem", "package", "version", "via", "opened_day", "fix_by", "exploited", "overdue")


def world(deps):
    return {"teams": [{"team_id": "t1", "token": T1}],
            "deployments": [{"deployment_id": d, "team_id": "t1", "criticality": c, "windows": list(w)} for d, (c, w) in sorted(deps.items())],
            "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS}


class Scripted:
    """Generates and runs a random script; keeps the model in step and compares every status."""

    def __init__(self, tc, rnd, full):
        self.tc, self.rnd, self.full = tc, rnd, full
        self.deps = {"d%d" % i: (rnd.randint(1, 5), sorted(rnd.sample(range(7), rnd.randint(1, 7)))) for i in range(1, rnd.randint(2, 4) + 1)}
        tc.srv.reset(world(self.deps))
        self.m = Model(self.deps)
        self.log = []
        self.n = 0
        self.aid = 0

    def do(self, kind, path, token, body, model_body=None):
        self.n += 1
        want = self.m.submit(kind, model_body if model_body is not None else body)
        st, resp = self.tc.srv.request("POST", path, token, {k: v for k, v in body.items()}, key="k%d" % self.n)
        self.log.append((kind, path, body, want, st))
        self.tc.assertEqual(st, want, "script step %d %s %s -> %s %s\nlog: %s" % (self.n, path, json.dumps(body), st, resp, json.dumps(self.log[-12:])))
        return st, resp

    def day(self, spread=2):
        return self.m.high + self.rnd.randint(0, spread)

    def step(self):
        r, m = self.rnd, self.m
        x = r.random()
        if x < 0.14 or not m.releases:
            p, v = r.choice(PKGS), r.choice(VERS)
            others = [q for q in PKGS if q != p]
            reqs = [{"package": q, "range": {"introduced": None, "fixed": None}} for q in r.sample(others, r.randint(0, 2))] if r.random() < 0.4 else []
            self.do("release", "/releases", FEED, {"package": p, "version": v, "day": self.day(), "requires": reqs})
        elif x < 0.30:
            self.aid += 1
            lo, hi = sorted(r.sample(VERS, 2), key=ver)
            rg = {"introduced": r.choice([None, lo]), "fixed": hi}
            self.do("advisory", "/advisories", FEED, {"advisory_id": "A%d" % self.aid, "package": r.choice(PKGS), "ranges": [rg],
                                                      "severity": r.choice([10, 45, 75, 95]), "likelihood": 5, "day": self.day()})
        elif x < 0.72:
            d = r.choice(sorted(self.deps))
            have = [(p, v) for p, vs in m.releases.items() for v in vs]
            r.shuffle(have)
            chosen, seen = [], set()
            for p, v in have[:r.randint(0, 4)]:
                if p not in seen:
                    seen.add(p)
                    chosen.append({"package": p, "version": v})
            day = self.day()
            if self.full and r.random() < 0.35:
                day = max(0, m.high - r.randint(0, 16))
            self.do("scan", "/deployments/%s/scans" % d, SCANNER, {"day": day, "packages": chosen}, {"day": day, "deployment_id": d, "packages": chosen})
        elif x < 0.80:
            d = r.choice(sorted(self.deps))
            body = {"day": self.day()}
            if r.random() < 0.6:
                body["criticality"] = r.randint(1, 5)
            if r.random() < 0.4 or "criticality" not in body:
                body["windows"] = sorted(r.sample(range(7), r.randint(1, 7)))
            self.do("change", "/deployments/%s/changes" % d, OPS, body, dict(body, deployment_id=d))
        elif self.full and m.adv:
            aid = r.choice(sorted(m.adv))
            y = r.random()
            if y < 0.4:
                body = {"day": self.day()}
                if r.random() < 0.6:
                    lo, hi = sorted(r.sample(VERS, 2), key=ver)
                    body["ranges"] = [{"introduced": r.choice([None, lo]), "fixed": hi}]
                if r.random() < 0.6 or "ranges" not in body:
                    body["severity"] = r.choice([5, 45, 75, 95])
                self.do("amend", "/advisories/%s/amendments" % aid, FEED, body, dict(body, id=aid))
            elif y < 0.55:
                body = {"day": self.day()}
                self.do("withdraw", "/advisories/%s/withdrawal" % aid, FEED, body, dict(body, id=aid))
            else:
                body = {"day": self.day()}
                if r.random() < 0.7:
                    body["since"] = r.randint(0, body["day"])
                self.do("flag", "/advisories/%s/exploited" % aid, FEED, body, dict(body, id=aid))

    # ---- comparison
    def read_exposures(self, query=""):
        st, body = self.tc.srv.request("GET", "/exposures?limit=500" + query, OPS)
        self.tc.assertEqual(st, 200, (query, body))
        return [{k: e[k] for k in EX_KEYS} for e in body["exposures"]]

    def compare(self, as_of=None, known=None):
        m = self.m
        a = m.high if as_of is None else as_of
        q = ("" if as_of is None else "&as_of=%d" % as_of) + ("" if known is None else "&known=%d" % known)
        want_ex, want_dep = m.replay(a, known)
        got = self.read_exposures(q)
        want = [{k: e[k] for k in EX_KEYS} for e in want_ex]
        ctx = "as_of=%s known=%s\nlog: %s" % (as_of, known, json.dumps([(l[0], l[2]) for l in self.log]))
        self.tc.assertEqual(got, want, ctx)
        st, summ = self.tc.srv.request("GET", "/summary" + ("?" + q[1:] if q else ""), OPS)
        self.tc.assertEqual(st, 200, summ)
        self.tc.assertEqual(summ, m.summary(a, known), ctx)
        if known is None:
            for d in self.deps:
                st, dep = self.tc.srv.request("GET", "/deployments/%s%s" % (d, "?as_of=%d" % as_of if as_of is not None else ""), OPS)
                self.tc.assertEqual(st, 200, dep)
                got_d = dep["deployment"]
                self.tc.assertEqual({k: got_d[k] for k in ("deployment_id", "criticality", "windows", "last_scan_day")},
                                    {k: want_dep[d][k] for k in ("deployment_id", "criticality", "windows", "last_scan_day")}, ctx + " " + d)
                self.tc.assertEqual([(p["package"], p["version"]) for p in got_d["packages"]],
                                    [(p["package"], p["version"]) for p in want_dep[d]["packages"]], ctx + " " + d)

    def compare_many(self):
        r, h = self.rnd, self.m.high
        self.compare()
        for as_of in sorted({r.randint(0, h) for _ in range(4)} | {h}):
            self.compare(as_of=as_of)
            if self.full:
                for known in sorted({r.randint(as_of, h) for _ in range(3)} | {as_of, h}):
                    self.compare(as_of=as_of, known=known)


class DifferentialBase(unittest.TestCase):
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

    def run_scripts(self, seed, count, steps, full):
        rnd = random.Random(seed)
        for i in range(count):
            with self.subTest(script=i):
                s = Scripted(self, rnd, full)
                for _ in range(steps):
                    s.step()
                s.compare_many()


class Stage3Subset(DifferentialBase):
    """Scripts the stage-3 service also handles: validates the model itself."""

    def test_K2_model_matches_the_service_on_scripts_without_late_scans_or_amendments(self):
        self.run_scripts(4041, 12, 45, full=False)


class Differential(DifferentialBase):
    def test_K2_K3_service_matches_the_model_on_random_scripts_seed_1(self):
        self.run_scripts(1, 8, 55, full=True)

    def test_K2_K3_service_matches_the_model_on_random_scripts_seed_2(self):
        self.run_scripts(2, 8, 55, full=True)

    def test_K2_K3_service_matches_the_model_on_random_scripts_seed_3(self):
        self.run_scripts(3, 8, 80, full=True)

    def test_K2_K3_service_matches_the_model_on_random_scripts_seed_4(self):
        self.run_scripts(4, 8, 40, full=True)


# --------------------------------------------------------------------------- hand-made cases
class Hand(ServerCase):
    def setUp(self):
        super().setUp()
        self.srv.reset(world({"d1": (3, range(7)), "d2": (2, range(7))}))

    def rel(self, pkg, v, day=0, reqs=()):
        st, b = self.post("/releases", FEED, {"package": pkg, "version": v, "day": day,
                                              "requires": [{"package": r, "range": {"introduced": None, "fixed": None}} for r in reqs]})
        self.assertEqual(st, 201, b)

    def adv(self, aid="A1", pkg="libz", rngs=None, sev=75, day=0):
        st, b = self.post("/advisories", FEED, {"advisory_id": aid, "package": pkg, "ranges": rngs or [{"introduced": None, "fixed": "1.2.0"}],
                                                "severity": sev, "likelihood": 1, "day": day})
        self.assertEqual(st, 201, b)
        return b

    def scan(self, d, entries, day, expect=200):
        st, b = self.post("/deployments/%s/scans" % d, SCANNER, {"day": day, "packages": [{"package": p, "version": v} for p, v in entries]})
        self.assertEqual(st, expect, b)
        return b

    def ex(self, query="", token=OPS):
        st, b = self.get("/exposures?limit=500" + query, token)
        self.assertEqual(st, 200, b)
        return b["exposures"]

    def one(self, query=""):
        (e,) = self.ex(query)
        return e

    def summary(self, query=""):
        st, b = self.get("/summary" + query, OPS)
        self.assertEqual(st, 200, b)
        return b

    def seed(self):
        self.rel("libz", "1.0.0")
        self.rel("libz", "1.2.0")
        self.adv(day=2)

    # ---- late scans
    def test_K2_a_late_scan_opens_an_exposure_in_the_past_with_an_earlier_fix_by(self):
        self.seed()
        self.scan("d1", [("libz", "1.0.0")], 10)
        e = self.one()
        self.assertEqual((e["opened_day"], e["fix_by"], e["overdue"]), (10, 40, False))
        self.scan("d1", [("libz", "1.0.0")], 5)            # 5 days late
        e = self.one()
        self.assertEqual((e["opened_day"], e["fix_by"]), (5, 35))
        self.assertEqual(self.ex("&as_of=4"), [])
        self.assertEqual(self.one("&as_of=7")["opened_day"], 5)
        self.rel("libz", "1.3.0", 36)                       # the highest day passes the earlier fix_by
        e = self.one()
        self.assertEqual((e["fix_by"], e["overdue"]), (35, True))
        self.assertEqual(self.summary()["overdue"], 1)

    def test_K2_a_late_scan_can_split_an_exposure(self):
        self.seed()
        self.scan("d1", [("libz", "1.0.0")], 3)
        self.scan("d1", [("libz", "1.0.0")], 10)
        self.assertEqual(self.one()["opened_day"], 3)
        self.scan("d1", [("libz", "1.2.0")], 6)            # safe from 6 until the scan of day 10
        e = self.one()
        self.assertEqual((e["opened_day"], e["fix_by"]), (10, 40))
        self.assertEqual(self.one("&as_of=4")["opened_day"], 3)
        self.assertEqual(self.ex("&as_of=7"), [])
        self.assertEqual(self.one("&as_of=10")["opened_day"], 10)

    def test_K2_a_late_scan_can_remove_a_past_exposure(self):
        self.seed()
        self.scan("d1", [("libz", "1.0.0")], 3)
        self.scan("d1", [("libz", "1.2.0")], 10)
        self.assertEqual(self.one("&as_of=5")["opened_day"], 3)
        self.assertEqual(self.ex(), [])
        self.scan("d1", [("libz", "1.2.0")], 3)            # replaces the day-3 scan (same day, accepted later)
        self.assertEqual(self.ex("&as_of=5"), [])
        self.assertEqual(self.summary("?as_of=5")["open_exposures"], 0)

    def test_K2_a_late_scan_moves_the_opening_when_the_advisory_comes_later(self):
        self.rel("libz", "1.0.0")
        self.scan("d1", [("libz", "1.0.0")], 8)
        self.adv(day=10)
        self.scan("d1", [("libz", "1.0.0")], 8)           # late (highest 10): the deployment ran it all along
        self.assertEqual(self.one()["opened_day"], 10)     # but the advisory covers nothing before day 10

    def test_K2_14_days_late_is_accepted_15_is_stale_time(self):
        self.seed()
        self.rel("libz", "1.3.0", 20)
        self.scan("d1", [("libz", "1.0.0")], 6)
        st, b = self.post("/deployments/d1/scans", SCANNER, {"day": 5, "packages": []})
        self.assertEqual((st, b["error"]["code"]), (409, "stale_time"))
        self.assertEqual(self.get("/deployments/d1", OPS)[1]["deployment"]["last_scan_day"], 6)

    def test_K2_other_requests_keep_the_strict_rule(self):
        self.seed()
        self.rel("libz", "1.3.0", 20)
        for path, token, body in (("/releases", FEED, {"package": "libz", "version": "1.4.0", "day": 19, "requires": []}),
                                  ("/advisories", FEED, {"advisory_id": "A9", "package": "libz", "ranges": [{"introduced": None, "fixed": None}],
                                                         "severity": 1, "likelihood": 1, "day": 19}),
                                  ("/advisories/A1/exploited", FEED, {"day": 19}),
                                  ("/deployments/d1/changes", OPS, {"day": 19, "criticality": 2}),
                                  ("/plans", OPS, {"day": 19, "slots": 1})):
            st, b = self.post(path, token, body)
            self.assertEqual((st, b["error"]["code"]), (409, "stale_time"), path)

    def test_K2_a_late_scan_neither_raises_nor_lowers_the_highest_day(self):
        self.seed()
        self.scan("d1", [("libz", "1.0.0")], 12)
        self.scan("d1", [("libz", "1.0.0")], 4)
        self.assertEqual(self.summary()["day"], 12)
        st, b = self.get("/summary?as_of=13", OPS)
        self.assertEqual(st, 422)
        st, b = self.post("/releases", FEED, {"package": "libz", "version": "9.9.9", "day": 11, "requires": []})
        self.assertEqual((st, b["error"]["code"]), (409, "stale_time"))

    def test_K2_last_scan_day_is_the_highest_scan_day_and_packages_follow_it(self):
        self.seed()
        self.scan("d1", [("libz", "1.0.0")], 10)
        self.scan("d1", [("libz", "1.2.0")], 5)
        _, b = self.get("/deployments/d1", OPS)
        self.assertEqual((b["deployment"]["last_scan_day"], b["deployment"]["packages"][0]["version"]), (10, "1.0.0"))
        _, b = self.get("/deployments/d1?as_of=7", OPS)
        self.assertEqual((b["deployment"]["last_scan_day"], b["deployment"]["packages"][0]["version"]), (5, "1.2.0"))
        resp = self.scan("d1", [("libz", "1.2.0")], 6)
        self.assertEqual((resp["deployment"]["last_scan_day"], resp["deployment"]["packages"][0]["version"]), (10, "1.0.0"))

    def test_K2_a_scan_of_the_same_day_replaces_the_earlier_one(self):
        self.seed()
        self.scan("d1", [("libz", "1.0.0")], 4)
        self.scan("d1", [("libz", "1.2.0")], 4)
        self.assertEqual(self.ex(), [])
        self.assertEqual(self.ex("&as_of=4"), [])

    def test_K2_a_late_scan_that_changes_what_the_later_scan_reports_nothing_about(self):
        self.seed()
        self.scan("d1", [("libz", "1.0.0")], 9)
        self.scan("d1", [("libz", "1.2.0")], 12)
        self.scan("d1", [("libz", "1.0.0")], 11)            # runs the vulnerable version only on day 11
        self.assertEqual(self.ex(), [])
        self.assertEqual(self.one("&as_of=11")["opened_day"], 9)
        self.assertEqual(self.one("&as_of=10")["opened_day"], 9)

    # ---- amendments, withdrawals
    def amend(self, aid, body, expect=200):
        st, b = self.post("/advisories/%s/amendments" % aid, FEED, body)
        self.assertEqual(st, expect, b)
        return b

    def test_K2_an_amended_severity_moves_fix_by_by_the_day_read(self):
        self.seed()
        self.scan("d1", [("libz", "1.0.0")], 2)
        self.assertEqual(self.one()["fix_by"], 32)
        self.rel("libz", "1.3.0", 12)
        b = self.amend("A1", {"day": 12, "severity": 95})
        self.assertEqual((b["advisory"]["severity"], b["advisory"]["amended_day"], b["advisory"]["withdrawn_day"]), (95, 12, None))
        e = self.one()
        self.assertEqual((e["opened_day"], e["fix_by"], e["overdue"]), (2, 9, True))
        self.assertEqual((self.one("&as_of=5")["fix_by"], self.one("&as_of=5")["overdue"]), (32, False))
        self.assertEqual(self.one("&as_of=12")["fix_by"], 9)
        self.assertEqual(self.summary("?as_of=5")["risk"], 3 * 75)
        self.assertEqual(self.summary()["risk"], 3 * 95 * 5)

    def test_K2_an_amendment_of_ranges_closes_and_opens_exposures_at_its_day(self):
        self.seed()
        self.rel("libz", "1.1.0", 2)
        self.scan("d1", [("libz", "1.1.0")], 3)             # inside A1 (below 1.2.0)
        self.scan("d2", [("libz", "1.2.0")], 3)             # outside
        self.assertEqual([e["deployment_id"] for e in self.ex()], ["d1"])
        self.amend("A1", {"day": 6, "ranges": [{"introduced": "1.2.0", "fixed": None}]})
        self.assertEqual([(e["deployment_id"], e["opened_day"]) for e in self.ex()], [("d2", 6)])
        self.assertEqual([e["deployment_id"] for e in self.ex("&as_of=5")], ["d1"])
        self.amend("A1", {"day": 9, "ranges": [{"introduced": None, "fixed": "1.2.0"}]})
        self.assertEqual([(e["deployment_id"], e["opened_day"]) for e in self.ex()], [("d1", 9)])    # a NEW exposure
        self.assertEqual([(e["deployment_id"], e["opened_day"]) for e in self.ex("&as_of=7")], [("d2", 6)])

    def test_K2_an_amendment_equal_to_the_current_values_sets_amended_day(self):
        self.seed()
        b = self.amend("A1", {"day": 4, "severity": 75})
        self.assertEqual(b["advisory"]["amended_day"], 4)
        _, g = self.get("/advisories/A1", OPS)
        self.assertEqual((g["advisory"]["amended_day"], g["advisory"]["withdrawn_day"]), (4, None))

    def test_K2_a_withdrawal_closes_every_exposure_and_is_permanent(self):
        self.seed()
        self.scan("d1", [("libz", "1.0.0")], 3)
        self.scan("d2", [("libz", "1.0.0")], 3)
        st, b = self.post("/advisories/A1/withdrawal", FEED, {"day": 7})
        self.assertEqual((st, b["advisory"]["withdrawn_day"]), (200, 7))
        self.assertEqual(self.ex(), [])
        self.assertEqual(len(self.ex("&as_of=6")), 2)
        self.assertEqual(self.summary()["open_exposures"], 0)
        for path, body in (("/advisories/A1/amendments", {"day": 8, "severity": 5}), ("/advisories/A1/withdrawal", {"day": 8}),
                           ("/advisories/A1/exploited", {"day": 8})):
            st, b = self.post(path, FEED, body)
            self.assertEqual((st, b["error"]["code"]), (409, "withdrawn"), path)
        st, b = self.post("/advisories", FEED, {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None, "fixed": None}],
                                                "severity": 1, "likelihood": 1, "day": 9})
        self.assertEqual((st, b["error"]["code"]), (409, "already_exists"))
        self.scan("d1", [("libz", "1.0.0")], 9)
        self.assertEqual(self.ex(), [])

    # ---- since
    def flag(self, aid, day, since=None, expect=200):
        body = {"day": day}
        if since is not None:
            body["since"] = since
        st, b = self.post("/advisories/%s/exploited" % aid, FEED, body)
        self.assertEqual(st, expect, b)
        return b

    def test_K2_since_moves_exploited_day_and_weight_A1(self):
        self.seed()
        self.scan("d1", [("libz", "1.0.0")], 3)
        self.rel("libz", "1.3.0", 30)
        b = self.flag("A1", 30, 24)
        self.assertEqual(b["advisory"]["exploited_day"], 24)
        self.assertFalse(self.one("&as_of=23")["exploited"])
        self.assertTrue(self.one("&as_of=24")["exploited"])
        self.assertEqual(self.summary("?as_of=23")["exploited_open"], 0)
        self.assertEqual(self.summary("?as_of=24")["exploited_open"], 1)
        self.assertEqual(self.summary("?as_of=23")["risk"], 3 * 75)                 # fix_by 33: not overdue yet
        self.assertEqual(self.summary("?as_of=24")["risk"], 3 * 75 * 10)

    def test_K2_without_since_the_flags_day_is_the_exploited_day(self):
        self.seed()
        self.scan("d1", [("libz", "1.0.0")], 3)
        b = self.flag("A1", 8)
        self.assertEqual(b["advisory"]["exploited_day"], 8)
        self.assertFalse(self.one("&as_of=7")["exploited"])
        self.assertTrue(self.one("&as_of=8")["exploited"])

    def test_K2_since_validation(self):
        self.seed()
        self.rel("libz", "1.3.0", 30)
        for bad in (31, -1, 1.5, "24", None, True, [24], {"d": 1}):
            st, b = self.post("/advisories/A1/exploited", FEED, {"day": 30, "since": bad})
            self.assertEqual((st, b["error"]["code"]), (422, "validation_failed"), bad)
        st, b = self.post("/advisories/A1/exploited", FEED, {"day": 30, "since": 1})
        self.assertEqual((st, b["error"]["code"]), (409, "before_publication"))      # published on day 2
        self.assertEqual(self.flag("A1", 30, 2)["advisory"]["exploited_day"], 2)       # since == published_day is fine
        st, b = self.post("/advisories/A1/exploited", FEED, {"day": 30, "since": 5})
        self.assertEqual((st, b["error"]["code"]), (409, "already_exploited"))

    def test_K2_since_equal_to_day_is_accepted(self):
        self.seed()
        self.assertEqual(self.flag("A1", 5, 5)["advisory"]["exploited_day"], 5)

    # ---- known
    def test_K3_a_late_scan_accepted_after_the_cutoff_is_invisible_for_known(self):
        self.seed()
        self.scan("d1", [("libz", "1.0.0")], 5)             # accepted first
        self.rel("libz", "1.3.0", 8)                         # the first request with day > 5
        self.scan("d1", [("libz", "1.0.0")], 3)             # late, accepted after it
        self.assertEqual(self.one("&as_of=5")["opened_day"], 3)
        self.assertEqual(self.one("&as_of=5&known=8")["opened_day"], 3)
        self.assertEqual(self.one("&as_of=5&known=5")["opened_day"], 5)
        self.assertEqual(self.one("&as_of=5&known=7")["opened_day"], 5)             # still before the day-8 request
        self.assertEqual(self.summary("?as_of=5&known=5")["open_exposures"], 1)
        self.assertEqual(self.ex("&as_of=4&known=5"), [])
        self.assertEqual(self.one("&as_of=4")["opened_day"], 3)

    def test_K3_known_equal_to_the_highest_day_is_the_plain_read(self):
        self.seed()
        self.scan("d1", [("libz", "1.0.0")], 5)
        self.rel("libz", "1.3.0", 8)
        self.scan("d1", [("libz", "1.0.0")], 3)
        for as_of in (0, 3, 5, 8):
            self.assertEqual(self.ex("&as_of=%d&known=8" % as_of), self.ex("&as_of=%d" % as_of))
            self.assertEqual(self.summary("?as_of=%d&known=8" % as_of), self.summary("?as_of=%d" % as_of))

    def test_K3_known_hides_a_flag_accepted_after_the_cutoff_A1(self):
        # uses assumption A1: the flag (day 8, since 4) restates day 5 for the reads that include it
        self.seed()
        self.scan("d1", [("libz", "1.0.0")], 3)
        self.rel("libz", "1.3.0", 6)                          # first request with day > 5
        self.flag("A1", 8, 4)
        self.assertTrue(self.one("&as_of=5")["exploited"])
        self.assertTrue(self.one("&as_of=5&known=8")["exploited"])
        self.assertFalse(self.one("&as_of=5&known=5")["exploited"])
        self.assertFalse(self.one("&as_of=5&known=7")["exploited"])
        self.assertEqual(self.summary("?as_of=5&known=5")["risk"], 3 * 75)
        self.assertEqual(self.summary("?as_of=5&known=8")["risk"], 3 * 75 * 10)

    def test_K3_validation(self):
        self.seed()
        self.scan("d1", [("libz", "1.0.0")], 10)
        for q in ("known=5", "as_of=5&known=4", "as_of=5&known=11", "as_of=5&known=", "as_of=5&known=01", "as_of=5&known=%2B6",
                  "as_of=5&known=6.0", "as_of=5&known=x", "as_of=5&known=-1", "as_of=5&known=6&known=7", "as_of=5&known=%206"):
            for path in ("/exposures?", "/summary?"):
                st, b = self.get(path + q, OPS)
                self.assertEqual((st, b["error"]["code"]), (422, "validation_failed"), path + q)
        for q in ("as_of=x&known=5", "as_of=11&known=11", "limit=0&as_of=5&known=6", "limit=1&after=bad&as_of=5&known=6"):
            self.assertEqual(self.get("/exposures?" + q, OPS)[0], 422, q)
        for q in ("as_of=5&known=5", "as_of=5&known=10", "as_of=10&known=10", "as_of=0&known=0"):
            self.assertEqual(self.get("/exposures?" + q, OPS)[0], 200, q)
            self.assertEqual(self.get("/summary?" + q, OPS)[0], 200, q)

    def test_K3_known_with_the_other_filters_and_teams(self):
        self.seed()
        self.scan("d1", [("libz", "1.0.0")], 5)
        self.scan("d2", [("libz", "1.0.0")], 5)
        self.rel("libz", "1.3.0", 8)
        self.assertEqual([e["deployment_id"] for e in self.ex("&as_of=5&known=5&deployment_id=d2")], ["d2"])
        self.assertEqual(len(self.ex("&as_of=5&known=5&ecosystem=plain")), 2)
        self.assertEqual(self.ex("&as_of=5&known=5&ecosystem=wren"), [])
        st, b = self.get("/exposures?as_of=5&known=5&limit=1", OPS)
        self.assertEqual((len(b["exposures"]), b["has_more"]), (1, True))
        st, b = self.get("/exposures?as_of=5&known=5&limit=1&after=d1/A1", OPS)
        self.assertEqual([e["deployment_id"] for e in b["exposures"]], ["d2"])
        self.assertEqual(self.get("/summary?as_of=5&known=5", T1)[0], 403)

    def test_K3_refusals_and_replays_are_not_acceptances(self):
        self.seed()
        self.scan("d1", [("libz", "1.0.0")], 5)
        st, b = self.post("/releases", FEED, {"package": "libz", "version": "5.0.0", "day": 50, "requires": "x"})     # 422: not accepted
        self.assertEqual(st, 422)
        st, b = self.post("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 6, "requires": []})        # 409: not accepted
        self.assertEqual(st, 409)
        self.scan("d1", [("libz", "1.0.0")], 2)             # late and accepted: still before any request above day 5
        self.assertEqual(self.one("&as_of=5&known=5")["opened_day"], 2)

    def test_K3_restart_keeps_every_answer(self):
        self.seed()
        self.scan("d1", [("libz", "1.0.0")], 5)
        self.rel("libz", "1.3.0", 8)
        self.scan("d1", [("libz", "1.0.0")], 3)
        self.amend("A1", {"day": 9, "severity": 95})
        qs = ("", "&as_of=5", "&as_of=5&known=5", "&as_of=8&known=8", "&as_of=4&known=8", "&as_of=9")
        reads = {q: self.ex(q) for q in qs}
        sums = {q: self.summary(q) for q in ("", "?as_of=5&known=5", "?as_of=9")}
        deps = {d: self.get("/deployments/%s?as_of=4" % d, OPS) for d in ("d1", "d2")}
        self.srv.kill()
        again = Server(self.srv.data_dir).start()
        type(self).srv = again
        for q, want in reads.items():
            self.assertEqual(again.request("GET", "/exposures?limit=500" + q, OPS)[1]["exposures"], want, q)
        for q, want in sums.items():
            self.assertEqual(again.request("GET", "/summary" + q, OPS)[1], want, q)
        for d, want in deps.items():
            self.assertEqual(again.request("GET", "/deployments/%s?as_of=4" % d, OPS), want)
        st, b = again.request("POST", "/deployments/d1/scans", SCANNER, {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]}, key="after-restart")
        self.assertEqual(st, 200, b)            # 9 - 14 < 2: still a late scan the restarted service accepts
        self.assertEqual(self.one("&as_of=3")["opened_day"], 2)


# --------------------------------------------------------------------------- volume
class Volume(unittest.TestCase):
    """300 deployments x 30 packages, 600 advisories, 180 days with late scans and amendments; 50 concurrent reads < 1 s."""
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

    def test_U25_reads_stay_under_a_second_at_full_volume(self):
        if self.boot_error:
            self.fail(str(self.boot_error))
        rnd = random.Random(25)
        s = self.srv
        deps = {"d%03d" % i: (rnd.randint(1, 5), range(7)) for i in range(300)}
        st, _ = s.request("POST", "/_test/reset", body=world(deps), timeout=10)
        self.assertEqual(st, 204)
        names = ["p%02d" % i for i in range(100)]
        n = [0]

        def post(path, token, body):
            n[0] += 1
            st, resp = s.request("POST", path, token, body, key="v%d" % n[0], timeout=10)
            return st, resp
        for p in names:
            for v in ("1.0.0", "1.1.0", "1.2.0", "2.0.0"):
                self.assertEqual(post("/releases", FEED, {"package": p, "version": v, "day": 0, "requires": []})[0], 201)
        for i in range(600):
            p = rnd.choice(names)
            self.assertEqual(post("/advisories", FEED, {"advisory_id": "A%03d" % i, "package": p, "severity": rnd.randint(0, 100), "likelihood": 5,
                                                        "ranges": [{"introduced": None, "fixed": rnd.choice(["1.1.0", "1.2.0", "2.0.0"])}], "day": 0})[0], 201)
        day = 0
        scans = 0
        for day in range(0, 180, 30):
            for d in deps:
                late = day - rnd.randint(0, 14) if day else 0
                pk = [{"package": p, "version": rnd.choice(["1.0.0", "1.1.0", "1.2.0"])} for p in rnd.sample(names, 30)]
                st, _ = post("/deployments/%s/scans" % d, SCANNER, {"day": max(0, late) if scans % 5 == 0 and day else day, "packages": pk})
                self.assertEqual(st, 200)
                scans += 1
            for i in range(10):
                post("/advisories/A%03d/amendments" % rnd.randrange(600), FEED, {"day": day, "severity": rnd.randint(0, 100)})
        post("/releases", FEED, {"package": "p00", "version": "9.0.0", "day": 179, "requires": []})
        results = []

        def reader(i):
            q = ["/exposures?limit=500", "/exposures?limit=500&as_of=%d" % rnd.randint(0, 179), "/summary?as_of=%d&known=%d" % (60, 120 + i),
                 "/exposures?limit=500&as_of=90&known=%d" % (150 + i % 20), "/summary"][i % 5]
            t0 = time.time()
            st, _ = s.request("GET", q, OPS, timeout=10)
            results.append((q, st, time.time() - t0))
        threads = [threading.Thread(target=reader, args=(i,)) for i in range(50)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        for q, st, dt in results:
            self.assertEqual(st, 200, q)
            self.assertLess(dt, 1.0, q)


if __name__ == "__main__":
    unittest.main()
