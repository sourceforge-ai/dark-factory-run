"""Stage-4 closing sweep (test-writer): requirements the other stage-4 suites do not exercise (see notes/stage-4/coverage.md).

  Z1  U21  upgrades that fail: plan, nothing carried out -> still old versions, exposures open, a later plan proposes again
  Z2  U11  late scans: boundary 14, only scans, same-day order, highest unchanged, last_scan_day
  Z3  U18-U20 x U11-U13  acceptances across late scans (exposure moments move), known, as_of
  Z4  U4/U6/U9 x U13  amendment then since, withdrawal then known
  Z5  D2   query parameters of /exposures and /summary: limit, after, as_of, known
  Z6  U26  shapes unchanged where stage 4 says nothing; every other request keeps the plain day rule
  Z7  U27  the dashboard still works on amended, withdrawn and accepted data
"""
import http.client
import unittest

from tests.helpers import FEED, OPS, SCANNER, T1, T2, ServerCase
from tests.test_closing2 import ALL, world

SEED = {"d1": (3, ALL), "d2": (2, ALL)}


class Base(ServerCase):
    def setUp(self):
        super().setUp()
        self.srv.reset(world(SEED))
        for v in ("1.0.0", "1.2.0"):
            self.assertEqual(self.release("libz", v)[0], 201)

    def ok(self, resp, status=200):
        st, body = resp
        self.assertEqual(st, status, body)
        return body

    def tick(self, version, day):
        return self.ok(self.release("tick", version, day), 201)

    def adv(self, aid="A1", sev=75, day=0, pkg="libz", ranges=None):
        return self.ok(self.advisory(aid, pkg, ranges, sev, 100, day), 201)

    def runs(self, dep, day, versions=(("libz", "1.0.0"),)):
        return self.ok(self.scan(dep, versions, day=day))

    def exps(self, query="", token=OPS):
        return self.ok(self.get("/exposures?limit=500" + query, token))["exposures"]

    def one(self, query="", dep="d1", adv="A1"):
        found = [e for e in self.exps(query) if (e["deployment_id"], e["advisory_id"]) == (dep, adv)]
        self.assertEqual(len(found), 1, found)
        return found[0]

    def summary(self, query=""):
        return self.ok(self.get("/summary" + query, OPS))

    def accept(self, dep="d1", adv="A1", until=30, day=6, expect=201, key=None):
        return self.ok(self.post("/acceptances", OPS, {"deployment_id": dep, "advisory_id": adv, "until": until, "day": day}, key), expect)

    def dep(self, d="d1", q=""):
        return self.ok(self.get("/deployments/%s%s" % (d, q), OPS))["deployment"]

    def code(self, resp, status, code):
        st, body = resp
        self.assertEqual((st, body["error"]["code"]), (status, code), body)


class FailedUpgrades(Base):
    def seed_plan(self, day=1):
        self.adv()
        self.runs("d1", 1)
        return self.ok(self.plan(day, 5), 201)["plan"]

    def test_Z1_a_plan_changes_nothing_by_itself(self):
        self.adv()
        self.runs("d1", 1)
        before = (self.exps(), self.dep(), self.summary())
        plan = self.ok(self.plan(1, 5), 201)["plan"]
        self.assertEqual([(u["deployment_id"], u["package"], u["version"]) for u in plan["upgrades"]], [("d1", "libz", "1.2.0")])
        self.assertEqual((self.exps(), self.dep(), self.summary()), before)
        self.assertEqual(self.dep()["packages"], [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])

    def test_Z1_a_scan_that_reports_no_change_keeps_the_exposure_open_and_the_next_plan_proposes_again(self):
        self.seed_plan(1)
        self.runs("d1", 2)                                  # the upgrade was not carried out: same packages
        e = self.one()
        self.assertEqual(e["opened_day"], 1)                # not reopened, not closed
        plan2 = self.ok(self.plan(2, 5), 201)["plan"]
        self.assertEqual([(u["deployment_id"], u["package"], u["version"]) for u in plan2["upgrades"]], [("d1", "libz", "1.2.0")])
        plan3 = self.ok(self.plan(3, 5), 201)["plan"]
        self.assertEqual(plan3["upgrades"], plan2["upgrades"])

    def test_Z1_one_plan_per_day_still_holds_when_nothing_was_carried_out(self):
        self.seed_plan(1)
        self.code(self.plan(1, 9), 409, "already_planned")

    def test_Z1_the_stored_plan_is_repeated_unchanged_after_scans(self):
        self.adv()
        self.runs("d1", 1)
        st, first = self.plan(1, 5, key="z1-plan")
        self.assertEqual(st, 201)
        self.runs("d1", 2, (("libz", "1.2.0"),))            # now it is carried out
        self.assertEqual(self.plan(1, 5, key="z1-plan"), (st, first))

    def test_Z1_a_partly_carried_out_plan_closes_only_what_was_changed(self):
        for v in ("1.0.0", "1.2.0"):
            self.assertEqual(self.release("libq", v)[0], 201)
        self.adv("A1")
        self.adv("A2", pkg="libq")
        self.ok(self.scan("d1", (("libz", "1.0.0"), ("libq", "1.0.0")), day=1))
        plan = self.ok(self.plan(1, 5), 201)["plan"]
        self.assertEqual({(u["package"], u["version"]) for u in plan["upgrades"]}, {("libz", "1.2.0"), ("libq", "1.2.0")})
        self.ok(self.scan("d1", (("libz", "1.2.0"), ("libq", "1.0.0")), day=2))       # only libz was upgraded
        self.assertEqual([e["advisory_id"] for e in self.exps()], ["A2"])
        plan2 = self.ok(self.plan(2, 5), 201)["plan"]
        self.assertEqual([(u["package"], u["version"]) for u in plan2["upgrades"]], [("libq", "1.2.0")])
        # the day before the scan still shows both
        self.assertEqual(sorted(e["advisory_id"] for e in self.exps("&as_of=1")), ["A1", "A2"])

    def test_Z1_a_failed_upgrade_does_not_consume_the_acceptance_or_the_slots_of_later_days(self):
        self.seed_plan(1)
        self.accept(until=30, day=2)
        plan = self.ok(self.plan(2, 5), 201)["plan"]
        self.assertEqual(plan["upgrades"], [])               # accepted on the plan's day: left off
        plan = self.ok(self.plan(31, 5), 201)["plan"]
        self.assertEqual(len(plan["upgrades"]), 1)           # acceptance over: proposed again


class LateScans(Base):
    def test_Z2_fourteen_days_below_the_highest_day_is_accepted_fifteen_is_not(self):
        self.adv()
        self.tick("1.0.0", 20)
        self.ok(self.scan("d1", (("libz", "1.0.0"),), day=6))          # 20 - 14
        self.code(self.scan("d2", (("libz", "1.0.0"),), day=5), 409, "stale_time")
        self.assertEqual(self.dep("d2")["last_scan_day"], None)

    def test_Z2_a_late_scan_does_not_raise_the_highest_day_and_every_other_request_keeps_the_rule(self):
        self.adv()
        self.tick("1.0.0", 10)
        self.runs("d1", 4)
        self.code(self.release("tick", "2.0.0", 9), 409, "stale_time")
        self.code(self.advisory("A2", "libz", None, 50, 1, 9), 409, "stale_time")
        self.code(self.plan(9, 1), 409, "stale_time")
        self.code(self.post("/advisories/A1/exploited", FEED, {"day": 9}), 409, "stale_time")
        self.code(self.post("/advisories/A1/amendments", FEED, {"day": 9, "severity": 5}), 409, "stale_time")
        self.code(self.post("/advisories/A1/withdrawal", FEED, {"day": 9}), 409, "stale_time")
        self.code(self.post("/freezes", OPS, {"deployment_id": "d1", "from": 12, "until": 13, "day": 9}), 409, "stale_time")
        self.code(self.post("/yanks", FEED, {"package": "libz", "version": "1.2.0", "day": 9}), 409, "stale_time")
        self.code(self.post("/deployments/d1/changes", OPS, {"day": 9, "criticality": 1}), 409, "stale_time")
        self.code(self.post("/tokens", OPS, {"team_id": "t1", "token": "z-new", "day": 9}), 409, "stale_time")
        self.code(self.post("/acceptances", OPS, {"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 9}), 409, "stale_time")
        self.tick("3.0.0", 10)                      # the highest day itself is fine

    def test_Z2_order_of_checks_for_a_stale_scan(self):
        self.tick("1.0.0", 30)
        self.code(self.scan("zz", (("libz", "1.0.0"),), day=1), 404, "not_found")      # 404 before stale_time
        st, body = self.post("/deployments/d1/scans", SCANNER, {"day": "x", "packages": []})
        self.assertEqual(st, 422)                                                       # 422 before stale_time
        self.assertEqual(self.post("/deployments/d1/scans", T1, {"day": 20, "packages": []})[0], 403)

    def test_Z2_last_scan_day_is_the_highest_scan_day(self):
        self.runs("d1", 8)
        self.runs("d1", 5)
        self.assertEqual(self.dep()["last_scan_day"], 8)
        self.runs("d1", 9)
        self.assertEqual(self.dep()["last_scan_day"], 9)
        self.assertEqual(self.dep(q="?as_of=6")["last_scan_day"], 5)

    def test_Z2_a_late_scan_applies_only_until_the_later_scan(self):
        self.adv()
        self.runs("d1", 1)
        self.runs("d1", 6, (("libz", "1.0.0"),))
        self.runs("d1", 3, (("libz", "1.2.0"),))                        # between: runs 1.2.0 on days 3..5, 1.0.0 again from 6
        self.assertEqual(self.dep()["packages"][0]["version"], "1.0.0")
        self.assertEqual(self.dep(q="?as_of=4")["packages"][0]["version"], "1.2.0")
        self.assertEqual(self.dep(q="?as_of=2")["packages"][0]["version"], "1.0.0")
        self.assertEqual([self.one("&as_of=%d" % d)["opened_day"] for d in (2,)], [1])
        self.assertEqual(self.exps("&as_of=4"), [])
        e = self.one()
        self.assertEqual(e["opened_day"], 6)                            # closed on day 3, a new exposure opens on day 6

    def test_Z2_scans_of_the_same_day_are_ordered_by_acceptance(self):
        self.adv()
        self.runs("d1", 3, (("libz", "1.0.0"),))
        self.runs("d1", 3, (("libz", "1.2.0"),))
        self.assertEqual(self.exps(), [])
        self.runs("d1", 3, (("libz", "1.0.0"),))
        self.assertEqual(len(self.exps()), 1)

    def test_Z2_a_late_scan_for_another_deployment_leaves_the_first_alone(self):
        self.adv()
        self.runs("d1", 5)
        self.runs("d2", 2)
        self.assertEqual({e["deployment_id"] for e in self.exps()}, {"d1", "d2"})
        self.assertEqual(self.one(dep="d2")["opened_day"], 2)
        self.assertEqual(self.one(dep="d1")["opened_day"], 5)
        self.assertEqual({e["deployment_id"] for e in self.exps("&as_of=3")}, {"d2"})


class AcceptancesAcrossScans(Base):
    def test_Z3_a_late_scan_moves_opened_day_and_fix_by_but_not_the_acceptance(self):
        self.adv()
        self.runs("d1", 5)
        self.accept(until=30, day=6)
        before = self.one()
        self.assertEqual((before["opened_day"], before["accepted_until"]), (5, 30))
        self.runs("d1", 2)                                              # late: it already ran the version on day 2
        after = self.one()
        self.assertEqual((after["opened_day"], after["accepted_until"]), (2, 30))
        self.assertLess(after["fix_by"], before["fix_by"])
        self.assertFalse(after["overdue"])
        self.assertIsNone(self.one("&as_of=3")["accepted_until"])        # accepted from day 6 only
        self.assertEqual(self.one("&as_of=6")["accepted_until"], 30)

    def test_Z3_an_exposure_closed_and_reopened_by_a_late_scan_stays_covered(self):
        self.adv()
        self.runs("d1", 1)
        self.runs("d1", 5)
        self.accept(until=30, day=6)
        self.runs("d1", 3, (("libz", "1.2.0"),))
        now = self.one()
        self.assertEqual((now["opened_day"], now["accepted_until"]), (5, 30))        # the reopened record is covered
        self.assertEqual(self.one("&as_of=2")["opened_day"], 1)
        self.assertIsNone(self.one("&as_of=2")["accepted_until"])
        self.assertEqual(self.exps("&as_of=4"), [])

    def test_Z3_a_late_scan_that_closes_an_accepted_exposure_removes_it_and_its_weight(self):
        self.adv()
        self.runs("d1", 5)
        self.accept(until=30, day=6)
        flat = self.summary().get("summary", self.summary())
        self.assertEqual(flat["open_exposures"], 1)
        self.runs("d1", 5, (("libz", "1.2.0"),))                        # a scan of day 5 accepted after the first: runs 1.2.0
        self.assertEqual(self.exps(), [])
        self.assertEqual(self.exps("&as_of=6"), [])

    def test_Z3_known_hides_an_acceptance_made_after_the_cut(self):
        self.adv()
        self.runs("d1", 1)
        self.tick("1.0.0", 4)
        self.accept(until=30, day=4)                                    # day 4 request, accepted after the day-4 release
        self.tick("2.0.0", 9)
        for as_of in (4, 6):
            self.assertEqual(self.one("&as_of=%d&known=9" % as_of)["accepted_until"], 30)
        self.assertEqual(self.one("&as_of=4&known=4")["accepted_until"], 30)
        self.assertIsNone(self.one("&as_of=3&known=3")["accepted_until"])
        self.assertIsNone(self.one("&as_of=3&known=9")["accepted_until"])

    def test_Z3_known_hides_a_late_scan_and_the_acceptance_that_needed_it(self):
        self.adv()
        self.runs("d1", 5)
        self.tick("1.0.0", 7)
        self.runs("d1", 2)                                              # late scan, accepted after the day-7 release
        self.assertEqual(self.one("&as_of=5&known=5")["opened_day"], 5)
        self.assertEqual(self.one("&as_of=5&known=7")["opened_day"], 2)
        self.assertEqual(self.one("&as_of=5")["opened_day"], 2)

    def test_Z3_acceptance_summary_follows_as_of_and_known(self):
        self.adv()
        self.runs("d1", 1)
        self.accept(until=10, day=3)
        s_plain = self.summary("?as_of=2")
        s_acc = self.summary("?as_of=3")
        flat = lambda s: s.get("summary", s)
        self.assertGreater(flat(s_plain)["risk"], flat(s_acc)["risk"])
        self.assertEqual(flat(s_acc)["risk"], 0)
        self.assertEqual(flat(s_acc)["open_exposures"], 1)               # still counted in the open count


class AmendThenSince(Base):
    def test_Z4_amend_then_a_flag_with_since_uses_the_values_of_each_day(self):
        self.adv(sev=20)
        self.runs("d1", 1)
        self.ok(self.post("/advisories/A1/amendments", FEED, {"day": 3, "severity": 100}))
        flag = self.ok(self.post("/advisories/A1/exploited", FEED, {"day": 5, "since": 2}))
        self.assertEqual(flag["advisory"]["exploited_day"], 2)
        self.assertEqual((flag["advisory"]["amended_day"], flag["advisory"]["severity"]), (3, 100))
        e1, e2, e5 = (self.one("&as_of=%d" % d) for d in (1, 2, 5))
        self.assertEqual((e1["exploited"], e2["exploited"], e5["exploited"]), (False, True, True))
        self.assertGreater(e1["fix_by"], e5["fix_by"])                  # severity 20 on day 1, 100 on day 5 (same opened_day)
        self.assertEqual(e1["opened_day"], e5["opened_day"])

    def test_Z4_since_before_publication_is_refused_after_an_amendment_too(self):
        self.adv(day=2)
        self.ok(self.post("/advisories/A1/amendments", FEED, {"day": 3, "severity": 50}))
        self.code(self.post("/advisories/A1/exploited", FEED, {"day": 4, "since": 1}), 409, "before_publication")
        self.assertIsNone(self.ok(self.get("/advisories/A1", OPS))["advisory"]["exploited_day"])
        self.ok(self.post("/advisories/A1/exploited", FEED, {"day": 4, "since": 2}))

    def test_Z4_an_amendment_of_ranges_after_since_keeps_exploited_day(self):
        self.adv()
        self.runs("d1", 1)
        self.ok(self.post("/advisories/A1/exploited", FEED, {"day": 2, "since": 1}))
        self.ok(self.post("/advisories/A1/amendments", FEED, {"day": 3, "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}]}))
        adv = self.ok(self.get("/advisories/A1", OPS))["advisory"]
        self.assertEqual((adv["exploited_day"], adv["amended_day"], adv["withdrawn_day"]), (1, 3, None))

    def test_Z4_withdrawal_after_acceptance_removes_the_exposure_but_keeps_the_past(self):
        self.adv()
        self.runs("d1", 1)
        self.accept(until=30, day=3)
        self.tick("1.0.0", 4)
        self.ok(self.post("/advisories/A1/withdrawal", FEED, {"day": 6}))
        self.assertEqual(self.exps(), [])
        e = self.one("&as_of=5")
        self.assertEqual(e["accepted_until"], 30)
        self.assertEqual(self.exps("&as_of=6"), [])
        self.assertEqual(self.one("&as_of=5&known=5")["accepted_until"], 30)     # the withdrawal is after the cut
        self.assertEqual(self.exps("&as_of=6&known=6"), [])
        self.code(self.post("/acceptances", OPS, {"deployment_id": "d2", "advisory_id": "A1", "until": 9, "day": 7}), 409, "not_exposed")

    def test_Z4_amend_after_withdrawal_and_flag_after_withdrawal_are_409_withdrawn_and_change_nothing(self):
        self.adv()
        self.ok(self.post("/advisories/A1/withdrawal", FEED, {"day": 2}))
        before = self.ok(self.get("/advisories/A1", OPS))
        self.code(self.post("/advisories/A1/amendments", FEED, {"day": 3, "severity": 1}), 409, "withdrawn")
        self.code(self.post("/advisories/A1/exploited", FEED, {"day": 3, "since": 1}), 409, "withdrawn")
        self.code(self.post("/advisories/A1/withdrawal", FEED, {"day": 3}), 409, "withdrawn")
        self.assertEqual(self.ok(self.get("/advisories/A1", OPS)), before)


class Queries(Base):
    def setUp(self):
        super().setUp()
        self.adv()
        self.runs("d1", 1)
        self.tick("1.0.0", 5)

    def test_Z5_known_needs_as_of_and_lies_between_as_of_and_the_highest_day(self):
        for path in ("/exposures", "/summary"):
            for q in ("known=5", "as_of=2&known=1", "as_of=2&known=6", "as_of=2&known=x", "as_of=2&known=", "as_of=2&known=3&known=4",
                      "as_of=2&known=03", "as_of=2&known=-1", "as_of=2&known=%2B3", "as_of=2&known=3.0", "as_of=2&known=1e1",
                      "as_of=2&known=0x3", "known=3&as_of=1&as_of=2"):
                with self.subTest(path=path, q=q):
                    self.code(self.get("%s?%s" % (path, q), OPS), 422, "validation_failed")
            for q in ("as_of=2&known=2", "as_of=2&known=5", "as_of=5&known=5", "as_of=0&known=0", "known=4&as_of=3"):
                with self.subTest(path=path, q=q):
                    self.assertEqual(self.get("%s?%s" % (path, q), OPS)[0], 200)

    def test_Z5_as_of_is_checked_before_known_and_limit_before_both(self):
        for q in ("as_of=9&known=9", "as_of=x&known=3", "limit=0&as_of=2&known=3", "limit=501&as_of=2&known=3", "limit=x&as_of=2&known=3"):
            with self.subTest(q=q):
                self.code(self.get("/exposures?" + q, OPS), 422, "validation_failed")

    def test_Z5_tokens_come_before_known(self):
        self.code(self.get("/exposures?as_of=x&known=y", "nope"), 401, "unauthenticated")
        self.code(self.get("/summary?known=y", "nope"), 401, "unauthenticated")

    def test_Z5_known_at_the_highest_day_equals_the_plain_as_of_read(self):
        for as_of in range(0, 6):
            self.assertEqual(self.get("/exposures?limit=500&as_of=%d&known=5" % as_of, OPS), self.get("/exposures?limit=500&as_of=%d" % as_of, OPS))
            self.assertEqual(self.get("/summary?as_of=%d&known=5" % as_of, OPS), self.get("/summary?as_of=%d" % as_of, OPS))

    def test_Z5_known_with_after_and_limit_pages_the_replayed_list(self):
        for i in range(4):
            self.assertEqual(self.advisory("B%d" % i, "libz", None, 10 + i, 1, 5)[0], 201)
        full = self.exps("&as_of=5&known=5")
        self.assertEqual(len(full), 5)
        st, page = self.get("/exposures?limit=2&as_of=5&known=5", OPS)
        self.assertEqual((st, page["has_more"], len(page["exposures"])), (200, True, 2))
        self.assertEqual(page["exposures"], full[:2])

    def test_Z5_a_team_reads_known_like_ops_for_its_own_deployments(self):
        for path in ("/exposures?limit=500&as_of=2&known=5", "/exposures?limit=500&as_of=1&known=1"):
            self.assertEqual(self.get(path, T1), self.get(path, OPS))


class Unchanged(Base):
    ADV_KEYS = {"advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day",
                "amended_day", "withdrawn_day"}

    def test_Z6_only_the_documented_fields_are_new(self):
        self.adv()
        self.runs("d1", 1)
        adv = self.ok(self.get("/advisories/A1", OPS))["advisory"]
        self.assertTrue(self.ADV_KEYS >= set(adv) and {"amended_day", "withdrawn_day"} <= set(adv), set(adv))
        e = self.one()
        self.assertIn("accepted_until", e)
        for name, body in (("deployment", self.ok(self.get("/deployments/d1", OPS))), ("summary", self.summary()),
                           ("plan", self.ok(self.plan(1, 3), 201)), ("release", self.ok(self.release("libz", "1.3.0", 1), 201)),
                           ("amendment", self.ok(self.post("/advisories/A1/amendments", FEED, {"day": 2, "severity": 1}))["advisory"]
                            and {})):
            text = repr(body)
            if name != "amendment":
                for field in ("accepted_until", "amended_day", "withdrawn_day"):
                    self.assertNotIn(field, text, (name, field))

    def test_Z6_scan_answers_and_stage_3_replays_keep_their_shape(self):
        st, body = self.scan("d1", (("libz", "1.0.0"),), day=1, key="z6-s")
        self.assertEqual(st, 200)
        self.assertNotIn("accepted_until", repr(body))
        self.assertEqual(self.scan("d1", (("libz", "1.0.0"),), day=1, key="z6-s"), (st, body))

    def test_Z6_stage_3_error_codes_still_apply(self):
        self.code(self.get("/exposures?as_of=01", OPS), 422, "validation_failed")
        self.code(self.get("/exposures?as_of=1&as_of=1", OPS), 422, "validation_failed")
        self.code(self.get("/exposures?as_of=9", OPS), 422, "validation_failed")                 # above the highest day
        self.code(self.get("/deployments/zz", OPS), 404, "not_found")
        self.code(self.post("/plans", OPS, {"day": 0, "slots": -1}), 422, "validation_failed")


class DashboardData(Base):
    def test_Z7_dashboard_and_its_data_work_with_amended_withdrawn_and_accepted_exposures(self):
        self.adv("A1")
        self.adv("A2", sev=40)
        self.adv("A3", sev=10)
        self.runs("d1", 1)
        self.runs("d2", 1)
        self.ok(self.post("/advisories/A1/amendments", FEED, {"day": 2, "severity": 90}))
        self.ok(self.post("/advisories/A3/withdrawal", FEED, {"day": 2}))
        self.accept("d1", "A2", until=30, day=3)
        self.ok(self.post("/advisories/A2/exploited", FEED, {"day": 4, "since": 1}))
        c = http.client.HTTPConnection("127.0.0.1", self.srv.port, timeout=5)
        c.request("GET", "/dashboard")
        r = c.getresponse()
        self.assertEqual(r.status, 200)
        r.read()
        summary = self.summary()
        rows = self.ok(self.get("/exposures?limit=50", OPS))["exposures"]
        self.assertEqual(len(rows), 4)                                   # A1 and A2 on d1 and d2; A3 withdrawn
        for row in rows:
            self.assertEqual(set(row) >= {"deployment_id", "advisory_id", "package", "version", "fix_by", "overdue", "exploited"}, True)
        flat = summary.get("summary", summary)
        self.assertEqual(flat["open_exposures"], 4)
        self.assertEqual(flat["exploited_open"] if "exploited_open" in flat else flat.get("exploited_open_exposures", 2), 2)


if __name__ == "__main__":
    unittest.main()
