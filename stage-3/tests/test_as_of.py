"""Stage 3, items H2/H3 (verifier): `as_of` on GET /exposures, /summary and /deployments/{id}
(T6-T9, T10), HTTP black-box.

Run: cd stage-3 && python -m unittest tests.test_as_of
"""
import itertools
import shutil
import tempfile
import unittest

from tests.helpers import FEED, OPS, SCANNER, T1, T2, WORLD, Server, ServerCase

LIBZ_LOW = [{"introduced": None, "fixed": "1.2.0"}]
TICKS = itertools.count(1)


def tup(e):
    return (e["deployment_id"], e["advisory_id"], e["version"], e["opened_day"], e["fix_by"], e["exploited"],
            e["overdue"])


def summary(day, open_, overdue, exploited_open, risk):
    return {"day": day, "open_exposures": open_, "overdue": overdue, "exploited_open": exploited_open, "risk": risk}


# --- helpers working on any Server, so restart and import tests can reuse them ---------------------------
def s_rel(srv, package, version, day=0, eco=None):
    body = {"package": package, "version": version, "day": day}
    if eco:
        body["ecosystem"] = eco
    st, resp = srv.post("/releases", FEED, body)
    assert st == 201, (st, resp)


def s_adv(srv, aid, package, ranges=None, severity=75, day=0, eco=None, likelihood=100):
    body = {"advisory_id": aid, "package": package, "severity": severity, "likelihood": likelihood,
            "ranges": ranges if ranges is not None else LIBZ_LOW, "day": day}
    if eco:
        body["ecosystem"] = eco
    st, resp = srv.post("/advisories", FEED, body)
    assert st == 201, (st, resp)


def s_scan(srv, dep, entries, day):
    pk = []
    for e in entries:
        if len(e) == 3:
            pk.append({"ecosystem": e[0], "package": e[1], "version": e[2]})
        else:
            pk.append({"package": e[0], "version": e[1]})
    st, resp = srv.post("/deployments/%s/scans" % dep, SCANNER, {"day": day, "packages": pk})
    assert st == 200, (st, resp)


def s_change(srv, dep, day, criticality=None, windows=None):
    body = {"day": day}
    if criticality is not None:
        body["criticality"] = criticality
    if windows is not None:
        body["windows"] = windows
    st, resp = srv.post("/deployments/%s/changes" % dep, OPS, body)
    assert st == 200, (st, resp)


def s_exploit(srv, aid, day):
    st, resp = srv.post("/advisories/%s/exploited" % aid, FEED, {"day": day})
    assert st == 200, (st, resp)


def s_tick(srv, day):
    s_rel(srv, "tick", "%d.0.0" % next(TICKS), day)


def snapshot(srv, as_of=None):
    q = "" if as_of is None else "&as_of=%d" % as_of
    q1 = "" if as_of is None else "?as_of=%d" % as_of
    out = {"exposures": srv.get("/exposures?limit=500" + q, OPS), "summary": srv.get("/summary" + q1, OPS)}
    for d in ("d1", "d2", "d3"):
        out[d] = srv.get("/deployments/%s%s" % (d, q1), OPS)
    return out


def play(srv, record=True):
    """A ten-day history. Returns {day: live snapshot taken once every request of that day was made}."""
    live = {}

    def end(day):
        if record:
            live[day] = snapshot(srv)

    for v in ("1.0.0", "1.1.0", "1.2.0"):
        s_rel(srv, "libz", v, 0)
    for v in ("1.0.0", "2.0.0"):
        s_rel(srv, "wlib", v, 0, "wren")
    s_adv(srv, "A1", "libz", LIBZ_LOW, severity=95, day=0)
    end(0)
    s_scan(srv, "d1", [("libz", "1.0.0"), ("wren", "wlib", "1.0.0")], 1)
    s_scan(srv, "d3", [("libz", "1.1.0")], 1)
    s_adv(srv, "A2", "wlib", [{"introduced": None, "fixed": "2.0.0"}], severity=60, day=1, eco="wren", likelihood=500)
    end(1)
    s_change(srv, "d1", 2, criticality=5)
    st, _ = srv.post("/plans", OPS, {"day": 2, "slots": 5})
    assert st == 201
    s_exploit(srv, "A1", 2)
    end(2)
    s_scan(srv, "d1", [("libz", "1.2.0"), ("wren", "wlib", "1.0.0")], 3)
    s_adv(srv, "A3", "libz", [{"introduced": "1.2.0", "fixed": None}], severity=20, day=3)
    s_scan(srv, "d2", [("libz", "1.2.0")], 3)
    end(3)
    s_change(srv, "d3", 4, windows=[2, 5])
    end(4)
    s_scan(srv, "d1", [("libz", "1.0.0"), ("wren", "wlib", "1.0.0")], 5)
    st, _ = srv.post("/plans", OPS, {"day": 5, "slots": 2})
    assert st == 201
    end(5)
    s_rel(srv, "libz", "1.3.0", 6)
    end(6)
    s_scan(srv, "d3", [], 7)
    end(7)
    s_exploit(srv, "A2", 8)
    s_change(srv, "d2", 8, criticality=4)
    end(8)
    s_tick(srv, 9)
    end(9)
    return live


class AsOf(ServerCase):
    def rel(self, package, version, day=0, eco=None):
        s_rel(self.srv, package, version, day, eco)

    def adv(self, aid="A1", package="libz", ranges=None, severity=75, day=0, eco=None):
        s_adv(self.srv, aid, package, ranges, severity, day, eco)

    def sc(self, dep, entries, day):
        s_scan(self.srv, dep, entries, day)

    def tick(self, day):
        s_tick(self.srv, day)

    def exps(self, query="", token=OPS):
        st, body = self.get("/exposures" + query, token)
        self.assertEqual(st, 200, body)
        return body["exposures"]

    def at(self, as_of, extra="", token=OPS):
        return [tup(e) for e in self.exps("?as_of=%d%s" % (as_of, extra), token)]

    def summ(self, as_of=None):
        st, body = self.get("/summary" + ("" if as_of is None else "?as_of=%d" % as_of), OPS)
        self.assertEqual(st, 200, body)
        return body

    def dep(self, dep="d1", as_of=None, token=OPS):
        st, body = self.get("/deployments/%s%s" % (dep, "" if as_of is None else "?as_of=%d" % as_of), token)
        self.assertEqual(st, 200, body)
        return body["deployment"]

    def bad(self, path):
        self.assertErr(self.get(path, OPS), 422, "validation_failed")


class Validation(AsOf):
    PATHS = ("/exposures", "/summary", "/deployments/d1")

    def test_T6_values_that_are_not_a_day(self):
        self.tick(5)
        for path in self.PATHS:
            for v in ("abc", "-1", "1.5", "", "true", "false", "null", "1e1", "99999999999999999999", "5.0", "--1"):
                with self.subTest(path=path, v=v):
                    self.bad("%s?as_of=%s" % (path, v))

    def test_T6_highest_accepted_day_is_the_upper_bound(self):
        self.tick(5)
        for path in self.PATHS:
            with self.subTest(path=path):
                self.assertEqual(self.get("%s?as_of=5" % path, OPS)[0], 200)
                self.assertEqual(self.get("%s?as_of=0" % path, OPS)[0], 200)
                self.bad(path + "?as_of=6")
                self.bad(path + "?as_of=1000")

    def test_T6_fresh_service_accepts_only_day_zero(self):
        for path in self.PATHS:
            with self.subTest(path=path):
                self.assertEqual(self.get(path + "?as_of=0", OPS)[0], 200)
                self.bad(path + "?as_of=1")

    def test_T6_a_422_does_not_raise_the_bound(self):
        self.tick(5)
        self.assertEqual(self.post("/releases", FEED, {"package": "BAD NAME", "version": "1.0.0", "day": 50})[0], 422)
        self.assertEqual(self.get("/summary", OPS)[1]["day"], 5)
        for path in self.PATHS:
            self.bad(path + "?as_of=6")

    def test_T6_a_stale_time_does_not_lower_or_raise_the_bound(self):
        self.tick(5)
        self.assertErr(self.post("/releases", FEED, {"package": "other", "version": "1.0.0", "day": 2}), 409, "stale_time")
        self.assertEqual(self.get("/summary?as_of=5", OPS)[0], 200)
        self.bad("/summary?as_of=6")

    def test_T6_each_kind_of_request_raises_the_bound(self):
        self.rel("libz", "1.0.0", 1)
        self.assertEqual(self.get("/summary?as_of=1", OPS)[0], 200)
        self.bad("/summary?as_of=2")
        self.adv("A1", "libz", None, 75, 2)
        self.assertEqual(self.get("/summary?as_of=2", OPS)[0], 200)
        self.bad("/summary?as_of=3")
        self.sc("d1", [("libz", "1.0.0")], 3)
        self.assertEqual(self.get("/summary?as_of=3", OPS)[0], 200)
        self.bad("/summary?as_of=4")
        s_exploit(self.srv, "A1", 4)
        self.assertEqual(self.get("/summary?as_of=4", OPS)[0], 200)
        self.bad("/summary?as_of=5")
        s_change(self.srv, "d1", 5, criticality=4)
        self.assertEqual(self.get("/summary?as_of=5", OPS)[0], 200)
        self.bad("/summary?as_of=6")
        self.assertEqual(self.plan(day=6, slots=1)[0], 201)
        self.assertEqual(self.get("/summary?as_of=6", OPS)[0], 200)
        self.bad("/summary?as_of=7")
        self.assertEqual(self.post("/tokens", OPS, {"team_id": "t1", "token": "fresh", "day": 7})[0], 200)
        self.assertEqual(self.get("/summary?as_of=7", OPS)[0], 200)
        self.bad("/summary?as_of=8")

    def test_T6_a_replayed_request_does_not_move_the_bound(self):
        first = self.post("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 3}, key="rk")
        self.assertEqual(first[0], 201)
        self.assertEqual(self.post("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 3}, key="rk"), first)
        self.bad("/summary?as_of=4")

    def test_T6_token_first_then_role_then_path_then_query(self):
        self.tick(5)
        self.assertErr(self.srv.request("GET", "/summary?as_of=abc", "bogus"), 401, "unauthenticated")
        self.assertErr(self.srv.request("GET", "/exposures?as_of=abc"), 401, "unauthenticated")
        self.assertErr(self.get("/summary?as_of=abc", T1), 403, "forbidden")
        self.assertErr(self.get("/deployments/nope?as_of=abc", OPS), 404, "not_found")
        self.assertErr(self.get("/deployments/d3?as_of=abc", T1), 404, "not_found")
        self.assertErr(self.get("/deployments/d3?as_of=1", T1), 404, "not_found")

    def test_T6_exposures_checks_limit_and_after_with_as_of(self):
        self.tick(5)
        for q in ("?as_of=abc&limit=10", "?limit=0&as_of=1", "?limit=501&as_of=1", "?after=zzz&as_of=0",
                  "?as_of=1&limit=abc", "?as_of=9&limit=0", "?after=a/b/c&as_of=abc"):
            with self.subTest(q=q):
                self.bad("/exposures" + q)

    def test_T6_exposures_unknown_deployment_is_404_with_valid_as_of(self):
        self.tick(5)
        self.assertErr(self.get("/exposures?deployment_id=nope&as_of=1", OPS), 404, "not_found")
        self.assertErr(self.get("/exposures?deployment_id=d3&as_of=1", T1), 404, "not_found")

    def test_T6_ecosystem_still_validated_with_as_of(self):
        self.tick(5)
        self.bad("/exposures?ecosystem=nope&as_of=1")

    def test_T6_team_may_not_read_the_summary_with_as_of(self):
        self.tick(5)
        self.assertErr(self.get("/summary?as_of=1", T2), 403, "forbidden")


class Exposures(AsOf):
    def test_T7_scan_opens_on_its_day_and_not_before(self):
        self.rel("libz", "1.0.0")
        self.rel("libz", "1.2.0")
        self.adv()
        self.sc("d1", [("libz", "1.0.0")], 3)
        self.tick(10)
        for d in (0, 1, 2):
            self.assertEqual(self.at(d), [], d)
        for d in (3, 9, 10):
            self.assertEqual(self.at(d), [("d1", "A1", "1.0.0", 3, 33, False, False)], d)

    def test_T7_advisory_publication_opens_on_its_day(self):
        self.rel("libz", "1.0.0")
        self.sc("d1", [("libz", "1.0.0")], 1)
        self.adv(day=4)
        self.tick(8)
        for d in (0, 1, 2, 3):
            self.assertEqual(self.at(d), [], d)
        self.assertEqual(self.at(4), [("d1", "A1", "1.0.0", 4, 34, False, False)])
        self.assertEqual(self.at(8), [("d1", "A1", "1.0.0", 4, 34, False, False)])

    def test_T7_closing_scan_removes_it_from_that_day_on(self):
        self.rel("libz", "1.0.0")
        self.rel("libz", "1.2.0")
        self.adv()
        self.sc("d1", [("libz", "1.0.0")], 1)
        self.sc("d1", [("libz", "1.2.0")], 5)
        self.tick(8)
        for d in (1, 4):
            self.assertEqual(self.at(d), [("d1", "A1", "1.0.0", 1, 31, False, False)], d)
        for d in (0, 5, 6, 8):
            self.assertEqual(self.at(d), [], d)
        self.assertEqual(self.exps(), [])

    def test_T7_reopening_is_a_new_exposure_with_a_new_fix_by(self):
        self.rel("libz", "1.0.0")
        self.rel("libz", "1.2.0")
        self.adv()
        self.sc("d1", [("libz", "1.0.0")], 1)
        self.sc("d1", [("libz", "1.2.0")], 5)
        self.sc("d1", [("libz", "1.0.0")], 8)
        self.tick(9)
        self.assertEqual(self.at(4), [("d1", "A1", "1.0.0", 1, 31, False, False)])
        self.assertEqual(self.at(6), [])
        self.assertEqual(self.at(7), [])
        self.assertEqual(self.at(8), [("d1", "A1", "1.0.0", 8, 38, False, False)])
        self.assertEqual(self.at(9), [("d1", "A1", "1.0.0", 8, 38, False, False)])

    def test_T7_version_is_the_one_run_then(self):
        for v in ("1.0.0", "1.1.0", "2.0.0"):
            self.rel("libz", v)
        self.adv(ranges=[{"introduced": None, "fixed": "2.0.0"}])
        self.sc("d1", [("libz", "1.0.0")], 1)
        self.sc("d1", [("libz", "1.1.0")], 3)
        self.tick(5)
        self.assertEqual(self.at(1), [("d1", "A1", "1.0.0", 1, 31, False, False)])
        self.assertEqual(self.at(2), [("d1", "A1", "1.0.0", 1, 31, False, False)])
        self.assertEqual(self.at(3), [("d1", "A1", "1.1.0", 1, 31, False, False)])
        self.assertEqual(self.at(5), [("d1", "A1", "1.1.0", 1, 31, False, False)])

    def test_T7_version_text_as_written_by_that_days_scan(self):
        self.rel("libz", "2.0", 0, "heron")
        self.rel("libz", "3.0", 0, "heron")
        self.adv("A1", "libz", [{"introduced": None, "fixed": "3.0"}], 75, 0, "heron")
        self.sc("d1", [("heron", "libz", "2.0.0")], 1)
        self.sc("d1", [("heron", "libz", "2.0")], 2)
        self.tick(3)
        self.assertEqual(self.at(1)[0][2], "2.0.0")
        self.assertEqual(self.at(2)[0][2], "2.0")
        self.assertEqual(self.at(1)[0][3], 1)
        self.assertEqual(self.at(2)[0][3], 1)

    def test_T7_exploited_is_exploited_day_at_most_as_of(self):
        self.rel("libz", "1.0.0")
        self.adv()
        self.sc("d1", [("libz", "1.0.0")], 1)
        s_exploit(self.srv, "A1", 6)
        self.tick(8)
        for d in (1, 5):
            self.assertEqual(self.at(d)[0][5], False, d)
        for d in (6, 7, 8):
            self.assertEqual(self.at(d)[0][5], True, d)
        self.assertEqual(self.exps()[0]["exploited"], True)

    def test_T7_advisory_exploited_before_the_exposure_opens(self):
        self.rel("libz", "1.0.0")
        self.adv()
        s_exploit(self.srv, "A1", 2)
        self.sc("d1", [("libz", "1.0.0")], 5)
        self.tick(6)
        self.assertEqual(self.at(4), [])
        self.assertEqual(self.at(5), [("d1", "A1", "1.0.0", 5, 35, True, False)])

    def test_T7_overdue_is_as_of_greater_than_fix_by(self):
        self.rel("libz", "1.0.0")
        self.adv(severity=95)
        self.sc("d1", [("libz", "1.0.0")], 1)
        self.tick(9)
        self.assertEqual(self.at(7), [("d1", "A1", "1.0.0", 1, 8, False, False)])
        self.assertEqual(self.at(8), [("d1", "A1", "1.0.0", 1, 8, False, False)])
        self.assertEqual(self.at(9), [("d1", "A1", "1.0.0", 1, 8, False, True)])
        self.assertEqual(self.exps()[0]["overdue"], True)

    def test_T7_fix_by_is_not_moved_by_changes_after_opening(self):
        self.rel("libz", "1.0.0")
        self.adv()
        self.sc("d1", [("libz", "1.0.0")], 2)
        s_change(self.srv, "d1", 4, criticality=5, windows=[1])
        self.sc("d1", [("libz", "1.0.0")], 5)
        self.tick(6)
        for d in (2, 3, 4, 5, 6):
            self.assertEqual(self.at(d), [("d1", "A1", "1.0.0", 2, 32, False, False)], d)

    def test_T7_two_scans_on_one_day_the_later_wins(self):
        self.rel("libz", "1.0.0")
        self.rel("libz", "1.2.0")
        self.adv()
        self.sc("d1", [("libz", "1.0.0")], 3)
        self.sc("d1", [("libz", "1.2.0")], 3)
        self.tick(4)
        self.assertEqual(self.at(3), [])
        self.assertEqual(self.at(4), [])

    def test_T7_two_scans_on_one_day_opened_by_the_later(self):
        self.rel("libz", "1.0.0")
        self.rel("libz", "1.2.0")
        self.adv()
        self.sc("d1", [("libz", "1.2.0")], 3)
        self.sc("d1", [("libz", "1.0.0")], 3)
        self.tick(4)
        self.assertEqual(self.at(2), [])
        self.assertEqual(self.at(3), [("d1", "A1", "1.0.0", 3, 33, False, False)])

    def test_T7_only_what_the_deployment_runs_then(self):
        for v in ("1.0.0", "1.2.0"):
            self.rel("libz", v)
        self.adv()
        self.sc("d1", [("libz", "1.0.0")], 1)
        self.sc("d2", [("libz", "1.0.0")], 2)
        self.sc("d1", [], 3)
        self.tick(4)
        self.assertEqual([x[0] for x in self.at(1)], ["d1"])
        self.assertEqual([x[0] for x in self.at(2)], ["d1", "d2"])
        self.assertEqual([x[0] for x in self.at(3)], ["d2"])

    def test_T7_listing_order_limit_and_after_apply(self):
        self.rel("libz", "1.0.0")
        self.adv("A1")
        self.adv("A2")
        for d in ("d3", "d1", "d2"):
            self.sc(d, [("libz", "1.0.0")], 1)
        self.sc("d2", [], 2)
        self.tick(3)
        want = [("d1", "A1"), ("d1", "A2"), ("d2", "A1"), ("d2", "A2"), ("d3", "A1"), ("d3", "A2")]
        st, body = self.get("/exposures?as_of=1&limit=500", OPS)
        self.assertEqual([(e["deployment_id"], e["advisory_id"]) for e in body["exposures"]], want)
        self.assertEqual(body["has_more"], False)
        st, body = self.get("/exposures?as_of=1&limit=4", OPS)
        self.assertEqual([(e["deployment_id"], e["advisory_id"]) for e in body["exposures"]], want[:4])
        self.assertEqual(body["has_more"], True)
        st, body = self.get("/exposures?as_of=1&limit=4&after=d2/A1", OPS)
        self.assertEqual([(e["deployment_id"], e["advisory_id"]) for e in body["exposures"]], want[3:])
        self.assertEqual(body["has_more"], False)
        # the same page after d2 emptied on day 2
        st, body = self.get("/exposures?as_of=2&limit=500", OPS)
        self.assertEqual([(e["deployment_id"], e["advisory_id"]) for e in body["exposures"]],
                         [x for x in want if x[0] != "d2"])
        st, body = self.get("/exposures?as_of=2&limit=2&after=d1/A2", OPS)
        self.assertEqual([(e["deployment_id"], e["advisory_id"]) for e in body["exposures"]], [("d3", "A1"), ("d3", "A2")])
        self.assertEqual(body["has_more"], False)
        st, body = self.get("/exposures?as_of=0", OPS)
        self.assertEqual((body["exposures"], body["has_more"]), ([], False))

    def test_T7_deployment_id_filter_applies(self):
        self.rel("libz", "1.0.0")
        self.adv()
        self.sc("d1", [("libz", "1.0.0")], 1)
        self.sc("d3", [("libz", "1.0.0")], 2)
        self.tick(3)
        self.assertEqual([x[0] for x in self.at(2, "&deployment_id=d3")], ["d3"])
        self.assertEqual(self.at(1, "&deployment_id=d3"), [])
        self.assertEqual([x[0] for x in self.at(2, "&deployment_id=d1")], ["d1"])

    def test_T7_ecosystem_filter_applies(self):
        self.rel("libz", "1.0.0")
        self.rel("wlib", "1.0.0", 0, "wren")
        self.adv("A1", "libz")
        self.adv("A2", "wlib", [{"introduced": None, "fixed": "2.0.0"}], 75, 0, "wren")
        self.sc("d1", [("libz", "1.0.0"), ("wren", "wlib", "1.0.0")], 2)
        self.tick(3)
        self.assertEqual([x[1] for x in self.at(2)], ["A1", "A2"])
        self.assertEqual([x[1] for x in self.at(2, "&ecosystem=wren")], ["A2"])
        self.assertEqual([x[1] for x in self.at(2, "&ecosystem=plain")], ["A1"])
        self.assertEqual(self.at(2, "&ecosystem=crane"), [])
        self.assertEqual(self.at(1, "&ecosystem=wren"), [])

    def test_T7_team_sees_only_own_deployments(self):
        self.rel("libz", "1.0.0")
        self.adv()
        for d in ("d1", "d2", "d3"):
            self.sc(d, [("libz", "1.0.0")], 1)
        self.tick(3)
        self.assertEqual([x[0] for x in self.at(1, token=T1)], ["d1", "d2"])
        self.assertEqual([x[0] for x in self.at(1, token=T2)], ["d3"])
        self.assertEqual([x[0] for x in self.at(1, token=OPS)], ["d1", "d2", "d3"])
        self.assertEqual(self.at(0, token=T1), [])
        self.assertEqual([x[0] for x in self.at(1, "&deployment_id=d1", token=T1)], ["d1"])
        self.assertErr(self.get("/exposures?as_of=1&deployment_id=d3", T1), 404, "not_found")

    def test_T7_exposure_has_the_same_fields_as_without_as_of(self):
        self.rel("libz", "1.0.0")
        self.adv()
        self.sc("d1", [("libz", "1.0.0")], 1)
        self.tick(2)
        self.assertEqual(self.get("/exposures?as_of=2", OPS), self.get("/exposures", OPS))
        self.assertEqual(set(self.exps("?as_of=2")[0]), set(self.exps()[0]))

    def test_T7_highest_day_equals_the_live_view_everywhere(self):
        self.rel("libz", "1.0.0")
        self.rel("libz", "1.2.0")
        self.adv(severity=95)
        self.sc("d1", [("libz", "1.0.0")], 1)
        self.sc("d2", [("libz", "1.0.0")], 2)
        s_change(self.srv, "d1", 3, criticality=1)
        s_exploit(self.srv, "A1", 4)
        self.sc("d2", [("libz", "1.2.0")], 12)
        for path in ("/exposures", "/summary", "/deployments/d1", "/deployments/d2", "/deployments/d3"):
            with self.subTest(path=path):
                self.assertEqual(self.get(path + "?as_of=12", OPS), self.get(path, OPS))
        self.assertEqual(self.get("/exposures?as_of=12&limit=1", OPS), self.get("/exposures?limit=1", OPS))

    def test_T7_reading_the_past_changes_nothing(self):
        self.rel("libz", "1.0.0")
        self.adv()
        self.sc("d1", [("libz", "1.0.0")], 3)
        self.tick(5)
        before = snapshot(self.srv)
        for d in range(6):
            snapshot(self.srv, d)
        self.assertEqual(snapshot(self.srv), before)
        self.assertEqual(self.plan(day=5, slots=1)[0], 201)  # a day at the bound is still open for requests

    def test_T7_a_plan_changes_no_past_exposure(self):
        for v in ("1.0.0", "1.2.0"):
            self.rel("libz", v)
        self.adv()
        self.sc("d1", [("libz", "1.0.0")], 0)
        self.assertEqual(self.plan(day=0, slots=3)[0], 201)
        self.tick(2)
        self.assertEqual(self.at(0), [("d1", "A1", "1.0.0", 0, 30, False, False)])
        self.assertEqual(self.at(2), [("d1", "A1", "1.0.0", 0, 30, False, False)])

    def test_T7_exposure_of_a_not_yet_released_scan_cannot_exist(self):
        # a scan of an unreleased version is refused, so it leaves no trace in any day
        self.rel("libz", "1.0.0")
        self.adv()
        self.assertErr(self.post("/deployments/d1/scans", SCANNER,
                                 {"day": 4, "packages": [{"package": "libz", "version": "1.1.0"}]}), 409, "unknown_release")
        self.tick(5)
        self.assertEqual(self.at(4), [])
        self.assertEqual(self.dep("d1", 4)["last_scan_day"], None)


class Summary(AsOf):
    def test_T8_empty_past_is_all_zero(self):
        self.tick(5)
        for d in range(6):
            self.assertEqual(self.summ(d), summary(d, 0, 0, 0, 0), d)

    def test_T8_day_is_as_of_and_counts_follow_the_exposures(self):
        self.rel("libz", "1.0.0")
        self.adv()
        self.sc("d1", [("libz", "1.0.0")], 3)
        self.tick(6)
        self.assertEqual(self.summ(2), summary(2, 0, 0, 0, 0))
        self.assertEqual(self.summ(3), summary(3, 1, 0, 0, 225))
        self.assertEqual(self.summ(6), summary(6, 1, 0, 0, 225))
        self.assertEqual(self.summ(), summary(6, 1, 0, 0, 225))

    def test_T8_weight_uses_criticality_as_of_that_day(self):
        self.rel("libz", "1.0.0")
        self.adv()
        self.sc("d1", [("libz", "1.0.0")], 1)
        s_change(self.srv, "d1", 4, criticality=5)
        s_change(self.srv, "d1", 6, criticality=1)
        self.tick(8)
        self.assertEqual(self.summ(1)["risk"], 3 * 75)
        self.assertEqual(self.summ(3)["risk"], 3 * 75)
        self.assertEqual(self.summ(4)["risk"], 5 * 75)
        self.assertEqual(self.summ(5)["risk"], 5 * 75)
        self.assertEqual(self.summ(6)["risk"], 1 * 75)
        self.assertEqual(self.summ(8)["risk"], 75)

    def test_T8_exploited_multiplies_by_ten_from_exploited_day(self):
        self.rel("libz", "1.0.0")
        self.adv()
        self.sc("d1", [("libz", "1.0.0")], 1)
        s_exploit(self.srv, "A1", 4)
        self.tick(7)
        self.assertEqual(self.summ(3), summary(3, 1, 0, 0, 225))
        self.assertEqual(self.summ(4), summary(4, 1, 0, 1, 2250))
        self.assertEqual(self.summ(7), summary(7, 1, 0, 1, 2250))

    def test_T8_overdue_multiplies_by_five_after_fix_by(self):
        self.rel("libz", "1.0.0")
        self.adv()
        self.sc("d1", [("libz", "1.0.0")], 1)
        self.tick(32)
        self.assertEqual(self.summ(31), summary(31, 1, 0, 0, 225))
        self.assertEqual(self.summ(32), summary(32, 1, 1, 0, 1125))

    def test_T8_exploited_and_overdue_together(self):
        self.rel("libz", "1.0.0")
        self.adv()
        self.sc("d1", [("libz", "1.0.0")], 1)
        s_exploit(self.srv, "A1", 3)
        self.tick(32)
        self.assertEqual(self.summ(31), summary(31, 1, 0, 1, 2250))
        self.assertEqual(self.summ(32), summary(32, 1, 1, 1, 11250))

    def test_T8_sums_every_open_exposure_with_its_own_weight(self):
        self.rel("libz", "1.0.0")
        self.adv("A1", severity=75)
        self.adv("A2", severity=40)
        self.sc("d1", [("libz", "1.0.0")], 1)  # crit 3
        self.sc("d2", [("libz", "1.0.0")], 1)  # crit 2
        self.sc("d3", [("libz", "1.0.0")], 2)  # crit 4
        s_exploit(self.srv, "A2", 3)
        self.tick(4)
        # as_of 1: d1 and d2 on A1 and A2
        self.assertEqual(self.summ(1), summary(1, 4, 0, 0, 3 * 75 + 3 * 40 + 2 * 75 + 2 * 40))
        self.assertEqual(self.summ(2), summary(2, 6, 0, 0, 3 * 75 + 3 * 40 + 2 * 75 + 2 * 40 + 4 * 75 + 4 * 40))
        self.assertEqual(self.summ(3), summary(3, 6, 0, 3, 3 * 75 + 30 * 40 + 2 * 75 + 20 * 40 + 4 * 75 + 40 * 40))

    def test_T8_a_closed_exposure_is_not_counted_after_it_closes(self):
        for v in ("1.0.0", "1.2.0"):
            self.rel("libz", v)
        self.adv()
        self.sc("d1", [("libz", "1.0.0")], 1)
        self.sc("d1", [("libz", "1.2.0")], 3)
        self.tick(4)
        self.assertEqual(self.summ(2), summary(2, 1, 0, 0, 225))
        self.assertEqual(self.summ(3), summary(3, 0, 0, 0, 0))
        self.assertEqual(self.summ(), summary(4, 0, 0, 0, 0))

    def test_T8_advisory_published_later_is_not_counted_earlier(self):
        self.rel("libz", "1.0.0")
        self.sc("d1", [("libz", "1.0.0")], 1)
        self.adv(day=5)
        self.tick(6)
        self.assertEqual(self.summ(4), summary(4, 0, 0, 0, 0))
        self.assertEqual(self.summ(5), summary(5, 1, 0, 0, 225))

    def test_T8_with_as_of_the_summary_has_the_same_fields(self):
        self.tick(2)
        self.assertEqual(set(self.summ(1)), {"day", "open_exposures", "overdue", "exploited_open", "risk"})

    def test_T8_summary_counts_match_the_exposures_listing_each_day(self):
        self.rel("libz", "1.0.0")
        self.adv("A1", severity=95)
        self.adv("A2", severity=10)
        for dep, day in (("d1", 1), ("d2", 2), ("d3", 3)):
            self.sc(dep, [("libz", "1.0.0")], day)
        s_exploit(self.srv, "A1", 4)
        self.tick(12)
        for d in range(13):
            es = self.exps("?limit=500&as_of=%d" % d)
            s = self.summ(d)
            self.assertEqual(s["open_exposures"], len(es), d)
            self.assertEqual(s["overdue"], sum(e["overdue"] for e in es), d)
            self.assertEqual(s["exploited_open"], sum(e["exploited"] for e in es), d)


class Deployments(AsOf):
    def test_T9_criticality_and_windows_as_then(self):
        s_change(self.srv, "d1", 4, criticality=5)
        s_change(self.srv, "d1", 6, windows=[1, 2])
        s_change(self.srv, "d1", 8, criticality=2, windows=[6])
        self.tick(9)
        for d, crit, win in ((0, 3, [0, 3]), (3, 3, [0, 3]), (4, 5, [0, 3]), (5, 5, [0, 3]), (6, 5, [1, 2]),
                             (7, 5, [1, 2]), (8, 2, [6]), (9, 2, [6])):
            with self.subTest(as_of=d):
                dep = self.dep("d1", d)
                self.assertEqual((dep["criticality"], dep["windows"]), (crit, win))
        self.assertEqual(self.dep("d1")["criticality"], 2)

    def test_T9_a_future_change_does_not_leak(self):
        self.tick(5)
        s_change(self.srv, "d2", 9, criticality=5, windows=[4])
        self.assertEqual(self.dep("d2", 5)["criticality"], 2)
        self.assertEqual(self.dep("d2", 5)["windows"], [1])
        self.assertEqual(self.dep("d2", 9)["windows"], [4])

    def test_T9_packages_from_the_latest_scan_up_to_that_day(self):
        for v in ("1.0.0", "1.2.0"):
            self.rel("libz", v)
        self.rel("other", "1.0.0")
        self.sc("d1", [("libz", "1.0.0")], 2)
        self.sc("d1", [("libz", "1.2.0"), ("other", "1.0.0")], 5)
        self.tick(7)
        self.assertEqual((self.dep("d1", 1)["packages"], self.dep("d1", 1)["last_scan_day"]), ([], None))
        self.assertEqual(self.dep("d1", 2)["packages"], [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])
        self.assertEqual(self.dep("d1", 2)["last_scan_day"], 2)
        for d in (3, 4):
            self.assertEqual(self.dep("d1", d)["packages"], [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])
            self.assertEqual(self.dep("d1", d)["last_scan_day"], 2)
        for d in (5, 6, 7):
            self.assertEqual(self.dep("d1", d)["packages"], [{"ecosystem": "plain", "package": "libz", "version": "1.2.0"},
                                                             {"ecosystem": "plain", "package": "other", "version": "1.0.0"}])
            self.assertEqual(self.dep("d1", d)["last_scan_day"], 5)

    def test_T9_before_the_first_scan_is_null_and_empty(self):
        self.tick(4)
        dep = self.dep("d3", 3)
        self.assertEqual((dep["packages"], dep["last_scan_day"]), ([], None))
        self.assertEqual((dep["deployment_id"], dep["team_id"], dep["criticality"]), ("d3", "t2", 4))

    def test_T9_an_empty_scan_is_a_scan(self):
        self.rel("libz", "1.0.0")
        self.sc("d1", [("libz", "1.0.0")], 1)
        self.sc("d1", [], 3)
        self.tick(4)
        self.assertEqual(self.dep("d1", 2)["last_scan_day"], 1)
        self.assertEqual((self.dep("d1", 3)["packages"], self.dep("d1", 3)["last_scan_day"]), ([], 3))
        self.assertEqual(self.dep("d1", 4)["last_scan_day"], 3)

    def test_T9_two_scans_one_day_the_later_wins(self):
        self.rel("libz", "1.0.0")
        self.rel("other", "1.0.0")
        self.sc("d1", [("libz", "1.0.0")], 2)
        self.sc("d1", [("other", "1.0.0")], 2)
        self.tick(3)
        self.assertEqual(self.dep("d1", 2)["packages"], [{"ecosystem": "plain", "package": "other", "version": "1.0.0"}])
        self.assertEqual(self.dep("d1", 2)["last_scan_day"], 2)
        self.assertEqual(self.dep("d1", 1)["packages"], [])

    def test_T9_scan_text_and_ecosystem_order_as_scanned(self):
        self.rel("libz", "2.0", 0, "heron")
        self.rel("libz", "1.2", 0, "crane")
        self.rel("abc", "1.0.0", 0, "wren")
        self.rel("zzz", "1.0.0")
        self.sc("d1", [("plain", "zzz", "1.0.0"), ("heron", "libz", "2.0.0"), ("crane", "libz", "1.2-0"),
                       ("wren", "abc", "1.0.0")], 2)
        self.tick(3)
        self.assertEqual(self.dep("d1", 2)["packages"], [
            {"ecosystem": "crane", "package": "libz", "version": "1.2-0"},
            {"ecosystem": "heron", "package": "libz", "version": "2.0.0"},
            {"ecosystem": "plain", "package": "zzz", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "abc", "version": "1.0.0"}])

    def test_T9_change_and_scan_are_independent(self):
        self.rel("libz", "1.0.0")
        self.sc("d1", [("libz", "1.0.0")], 2)
        s_change(self.srv, "d1", 5, criticality=4)
        self.tick(6)
        dep = self.dep("d1", 5)
        self.assertEqual((dep["criticality"], dep["last_scan_day"], len(dep["packages"])), (4, 2, 1))
        dep = self.dep("d1", 4)
        self.assertEqual((dep["criticality"], dep["last_scan_day"]), (3, 2))

    def test_T9_same_fields_as_without_as_of(self):
        self.rel("libz", "1.0.0")
        self.sc("d1", [("libz", "1.0.0")], 1)
        self.tick(2)
        self.assertEqual(set(self.dep("d1", 1)), set(self.dep("d1")))
        self.assertEqual(self.dep("d1", 2), self.dep("d1"))

    def test_T9_teams_read_their_own_only(self):
        self.tick(3)
        self.assertEqual(self.dep("d1", 2, T1)["deployment_id"], "d1")
        self.assertEqual(self.dep("d3", 2, T2)["deployment_id"], "d3")
        self.assertErr(self.get("/deployments/d3?as_of=2", T1), 404, "not_found")
        self.assertErr(self.get("/deployments/d1?as_of=2", T2), 404, "not_found")
        self.assertErr(self.get("/deployments/zzz?as_of=2", OPS), 404, "not_found")

    def test_T9_scan_reports_that_changed_nothing_in_the_record_do_not_shift_old_days(self):
        self.rel("libz", "1.0.0")
        self.sc("d1", [("libz", "1.0.0")], 1)
        self.sc("d1", [("libz", "1.0.0")], 4)
        self.tick(5)
        self.assertEqual(self.dep("d1", 3)["last_scan_day"], 1)
        self.assertEqual(self.dep("d1", 4)["last_scan_day"], 4)


class Timeline(AsOf):
    """Every day of a ten-day history, read afterwards with as_of, equals the live view taken at the end of
    that day (T6-T9): nothing later leaks into an earlier day."""

    def test_T6_each_past_day_equals_the_live_view_taken_then(self):
        live = play(self.srv)
        for d in range(10):
            got = snapshot(self.srv, d)
            for part in ("exposures", "summary", "d1", "d2", "d3"):
                with self.subTest(day=d, part=part):
                    self.assertEqual(got[part], live[d][part])
        self.assertEqual(snapshot(self.srv, 9), snapshot(self.srv))

    def test_T6_the_history_is_not_trivially_flat(self):
        live = play(self.srv)
        sizes = [len(live[d]["exposures"][1]["exposures"]) for d in range(10)]
        self.assertEqual(sizes[0], 0)
        self.assertGreater(max(sizes), 2)
        self.assertGreater(len(set(sizes)), 2)
        self.assertGreater(len({repr(live[d]["summary"]) for d in range(10)}), 6)

    def test_T6_reading_in_any_order_gives_the_same_answers(self):
        play(self.srv, record=False)
        first = {d: snapshot(self.srv, d) for d in range(10)}
        second = {d: snapshot(self.srv, d) for d in reversed(range(10))}
        self.assertEqual(first, second)


class RestartAndExport(unittest.TestCase):
    def test_T6_restart_after_kill_keeps_every_past_answer(self):
        d = tempfile.mkdtemp(prefix="exposure-asof-")
        self.addCleanup(shutil.rmtree, d, True)
        srv = Server(d).start()
        self.addCleanup(srv.kill)
        srv.reset()
        live = play(srv)
        before = {day: snapshot(srv, day) for day in range(10)}
        srv.kill()
        srv = Server(d).start()
        self.addCleanup(srv.kill)
        for day in range(10):
            self.assertEqual(snapshot(srv, day), before[day], day)
            for part in ("exposures", "summary", "d1", "d2", "d3"):
                self.assertEqual(snapshot(srv, day)[part], live[day][part], (day, part))
        self.assertEqual(srv.get("/summary?as_of=10", OPS)[0], 422)
        self.assertEqual(snapshot(srv, 9), snapshot(srv))

    def test_T6_new_requests_after_restart_extend_the_history(self):
        d = tempfile.mkdtemp(prefix="exposure-asof-")
        self.addCleanup(shutil.rmtree, d, True)
        srv = Server(d).start()
        self.addCleanup(srv.kill)
        srv.reset()
        play(srv, record=False)
        before = {day: snapshot(srv, day) for day in range(10)}
        srv.kill()
        srv = Server(d).start()
        self.addCleanup(srv.kill)
        s_scan(srv, "d2", [("libz", "1.0.0")], 11)
        for day in range(10):
            self.assertEqual(snapshot(srv, day), before[day], day)
        self.assertEqual(srv.get("/summary?as_of=10", OPS)[1]["day"], 10)
        self.assertEqual(srv.get("/deployments/d2?as_of=11", OPS)[1]["deployment"]["last_scan_day"], 11)
        self.assertEqual(srv.get("/deployments/d2?as_of=10", OPS)[1]["deployment"]["last_scan_day"], 3)

    def test_T6_export_import_keeps_every_past_answer(self):
        a = Server().start()
        self.addCleanup(a.stop)
        a.reset()
        play(a, record=False)
        before = {day: snapshot(a, day) for day in range(10)}
        st, doc = a.request("GET", "/_test/export", timeout=10)
        self.assertEqual(st, 200)
        b = Server().start()
        self.addCleanup(b.stop)
        self.assertEqual(b.request("POST", "/_test/import", body=doc, timeout=10)[0], 204)
        for day in range(10):
            self.assertEqual(snapshot(b, day), before[day], day)
        self.assertEqual(b.get("/summary?as_of=10", OPS)[0], 422)
        self.assertEqual(snapshot(b, 9), snapshot(b))
        # and the import keeps accepting requests on top of that history
        s_scan(b, "d2", [("libz", "1.0.0")], 10)
        self.assertEqual(b.get("/summary?as_of=10", OPS)[0], 200)
        for day in range(10):
            self.assertEqual(snapshot(b, day), before[day], day)

    def test_T6_import_replaces_the_history_of_the_target(self):
        a = Server().start()
        self.addCleanup(a.stop)
        a.reset()
        s_rel(a, "libz", "1.0.0", 2)
        st, doc = a.request("GET", "/_test/export", timeout=10)
        b = Server().start()
        self.addCleanup(b.stop)
        b.reset()
        play(b, record=False)
        self.assertEqual(b.request("POST", "/_test/import", body=doc, timeout=10)[0], 204)
        self.assertEqual(b.get("/summary?as_of=2", OPS)[1], summary(2, 0, 0, 0, 0))
        self.assertEqual(b.get("/summary?as_of=3", OPS)[0], 422)
        self.assertEqual(b.get("/deployments/d1?as_of=2", OPS)[1]["deployment"]["last_scan_day"], None)

    def test_T6_reset_forgets_the_history(self):
        a = Server().start()
        self.addCleanup(a.stop)
        a.reset()
        play(a, record=False)
        a.reset()
        self.assertEqual(a.get("/summary?as_of=1", OPS)[0], 422)
        self.assertEqual(a.get("/summary?as_of=0", OPS)[1], summary(0, 0, 0, 0, 0))
        self.assertEqual(a.get("/deployments/d1?as_of=0", OPS)[1]["deployment"]["packages"], [])


if __name__ == "__main__":
    unittest.main()
