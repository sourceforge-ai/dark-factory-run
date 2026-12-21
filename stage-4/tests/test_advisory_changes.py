"""Stage 4, item K1 (implementer-2-backup): advisory amendments, withdrawals and late exploit flags (`since`).

Spec: stage-4.md "Amendments and withdrawals" and "Exploits found late"; stage-1 section 7 and 12 and the check order
(token, caller, path ids, body, repeated key, stale_time, state). HTTP black-box. The effects of amendments and
withdrawals on exposures over time (as_of, known, late scans) belong to the temporal tests; here only the API
contract and a few direct effects on GET /exposures and GET /summary.

Decisions (lead): state errors in the order withdrawn, then already_exploited, then before_publication. Refusals that
are stored after the key check: stale_time, withdrawn, before_publication, already_exploited; 401, 403, path 404 and
422 are not stored. An amendment equal to the current values still sets amended_day.

Run (one module at a time): cd stage-4 && python -m unittest tests.test_advisory_changes
"""
import unittest

from tests.helpers import FEED, OPS, SCANNER, T1, T2, Server, ServerCase

R12 = [{"introduced": "1.0.0", "fixed": "1.2.0"}]
R13 = [{"introduced": "1.0.0", "fixed": "1.3.0"}]
KEYS = {"advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day",
        "amended_day", "withdrawn_day"}
NO = object()


class K(ServerCase):
    def amend(self, aid="A1", body=None, key=None, token=FEED):
        return self.post("/advisories/%s/amendments" % aid, token, body, key)

    def withdraw(self, aid="A1", body=None, key=None, token=FEED):
        return self.post("/advisories/%s/withdrawal" % aid, token, body, key)

    def flag(self, aid="A1", day=0, since=NO, key=None, token=FEED):
        body = {"day": day}
        if since is not NO:
            body["since"] = since
        return self.post("/advisories/%s/exploited" % aid, token, body, key)

    def adv_get(self, aid="A1"):
        st, body = self.get("/advisories/" + aid, OPS)
        self.assertEqual(st, 200, body)
        return body["advisory"]

    def exps(self, query=""):
        st, body = self.get("/exposures" + query, OPS)
        self.assertEqual(st, 200, body)
        return body["exposures"]

    def summary(self):
        st, body = self.get("/summary", OPS)
        self.assertEqual(st, 200, body)
        return body

    def restart(self):
        self.srv.kill()
        type(self).srv = Server(self.srv.data_dir).start(wait=30)

    def day(self):
        return self.summary()["day"]

    def ok(self, resp):
        self.assertEqual(resp[0], 200, resp[1])
        return resp[1]["advisory"]

    def bad(self, resp):
        self.assertErr(resp, 422, "validation_failed")

    def world(self, published=0, severity=75, ranges=None):
        """libz 1.0.0, 1.2.0, 1.3.0 released; A1 published; d1 runs 1.0.0, d2 runs 1.2.0."""
        for v in ("1.0.0", "1.2.0", "1.3.0"):
            self.assertEqual(self.release(version=v)[0], 201)
        self.assertEqual(self.advisory(severity=severity, day=published, ranges=ranges)[0], 201)
        self.assertEqual(self.scan(dep="d1", packages=(("libz", "1.0.0"),), day=published)[0], 200)
        self.assertEqual(self.scan(dep="d2", packages=(("libz", "1.2.0"),), day=published)[0], 200)

    def heron_advisory(self, day=0, ranges=None):
        self.assertEqual(self.post("/releases", FEED, {"ecosystem": "heron", "package": "libh", "version": "2.0",
                                                       "day": day})[0], 201)
        body = {"advisory_id": "H1", "ecosystem": "heron", "package": "libh",
                "ranges": ranges or [{"introduced": "1.0", "fixed": "2.0"}], "severity": 50, "likelihood": 1, "day": day}
        self.assertEqual(self.post("/advisories", FEED, body)[0], 201)


class Auth(K):
    def test_K1_amendments_and_withdrawal_are_for_the_feed_only(self):
        self.world()
        for tok in (SCANNER, T1, T2, OPS):
            with self.subTest(token=tok):
                self.assertErr(self.amend(body={"day": 1, "severity": 10}, token=tok), 403, "forbidden")
                self.assertErr(self.withdraw(body={"day": 1}, token=tok), 403, "forbidden")
        self.assertEqual(self.adv_get()["amended_day"], None)
        self.assertEqual(self.adv_get()["withdrawn_day"], None)
        self.assertEqual(self.day(), 0)

    def test_K1_bad_or_missing_token_is_401_before_everything(self):
        self.world()
        for tok in (None, "bogus"):
            with self.subTest(token=tok):
                self.assertErr(self.srv.request("POST", "/advisories/A1/amendments", tok, {"zzz": 1}, key="k"),
                               401, "unauthenticated")
                self.assertErr(self.srv.request("POST", "/advisories/nope/withdrawal", tok, {"zzz": 1}, key="k"),
                               401, "unauthenticated")

    def test_K1_403_beats_unknown_advisory_and_bad_body(self):
        self.world()
        self.assertErr(self.amend("nope", {"zzz": 1}, token=OPS), 403, "forbidden")
        self.assertErr(self.withdraw("nope", {"zzz": 1}, token=T1), 403, "forbidden")

    def test_K1_unknown_advisory_is_404_before_the_body_is_checked(self):
        self.world()
        self.assertErr(self.amend("nope", {"day": 1, "severity": 5}), 404, "not_found")
        self.assertErr(self.amend("nope", {"zzz": 1}), 404, "not_found")
        self.assertErr(self.withdraw("nope", {"day": 1}), 404, "not_found")
        self.assertErr(self.withdraw("nope", {"zzz": 1}), 404, "not_found")
        self.assertErr(self.amend("a1", {"day": 1, "severity": 5}), 404, "not_found")       # ids compare exactly
        self.assertEqual(self.day(), 0)

    def test_K1_read_of_an_advisory_is_still_ops_only(self):
        self.world()
        for tok in (FEED, SCANNER, T1):
            self.assertErr(self.get("/advisories/A1", tok), 403, "forbidden")
        self.assertErr(self.get("/advisories/A1", None), 401, "unauthenticated")


class AmendValidation(K):
    def test_K1_amendment_needs_day_and_one_of_ranges_and_severity(self):
        self.world()
        for i, b in enumerate([{}, {"day": 1}, {"ranges": R13}, {"severity": 5}, {"ranges": R13, "severity": 5},
                               {"day": 1, "ranges": None}, {"day": 1, "severity": None},
                               {"day": 1, "ranges": None, "severity": None}]):
            with self.subTest(i=i, body=b):
                self.bad(self.amend(body=b))
        self.assertEqual(self.day(), 0)

    def test_K1_amendment_fields_are_exactly_day_ranges_severity(self):
        self.world()
        for i, b in enumerate([{"day": 1, "severity": 5, "extra": 1}, {"day": 1, "likelihood": 5},
                               {"day": 1, "severity": 5, "since": 0}, {"day": 1, "ranges": R13, "advisory_id": "A1"},
                               {"day": 1, "severity": 5, "package": "libz"},
                               {"day": 1, "severity": 5, "ecosystem": "plain"}]):
            with self.subTest(i=i, body=b):
                self.bad(self.amend(body=b))

    def test_K1_day_must_be_an_integer_from_zero(self):
        self.world()
        for d in (-1, "1", 1.5, True, False, None, [1], {}):
            with self.subTest(day=d):
                self.bad(self.amend(body={"day": d, "severity": 5}))
                self.bad(self.withdraw(body={"day": d}))

    def test_K1_severity_is_an_integer_from_0_to_100(self):
        self.world()
        for sev in (101, -1, 50.5, 1.0, "50", True, False, [50], {}, 1000):
            with self.subTest(severity=sev):
                self.bad(self.amend(body={"day": 1, "severity": sev}))
        for sev in (0, 100, 40, 39):
            with self.subTest(good=sev):
                self.ok(self.amend(body={"day": 1, "severity": sev}))

    def test_K1_ranges_one_to_ten_entries(self):
        self.world()
        self.bad(self.amend(body={"day": 1, "ranges": []}))
        self.bad(self.amend(body={"day": 1, "ranges": "x"}))
        self.bad(self.amend(body={"day": 1, "ranges": {"introduced": None, "fixed": None}}))
        ten = [{"introduced": "%d.0.0" % i, "fixed": "%d.5.0" % i} for i in range(10)]
        self.bad(self.amend(body={"day": 1, "ranges": ten + [{"introduced": None, "fixed": None}]}))
        self.ok(self.amend(body={"day": 1, "ranges": ten}))
        self.assertEqual(self.adv_get()["ranges"], ten)

    def test_K1_each_range_has_exactly_introduced_and_fixed(self):
        self.world()
        for i, r in enumerate([{"introduced": "1.0.0"}, {"fixed": "1.2.0"}, {},
                               {"introduced": "1.0.0", "fixed": "1.2.0", "x": 1}, "1.0.0", None, 5, ["1.0.0", "1.2.0"]]):
            with self.subTest(i=i, range=r):
                self.bad(self.amend(body={"day": 1, "ranges": [r]}))

    def test_K1_range_bounds_are_versions_of_the_advisorys_ecosystem(self):
        self.world()
        for bad in ("1.0", "01.0.0", "1.0.0-rc1", "", "1.0.0 ", 1, True, "x" * 65):
            with self.subTest(plain=bad):
                self.bad(self.amend(body={"day": 1, "ranges": [{"introduced": bad, "fixed": None}]}))
                self.bad(self.amend(body={"day": 1, "ranges": [{"introduced": None, "fixed": bad}]}))
        self.heron_advisory()
        self.ok(self.amend("H1", {"day": 1, "ranges": [{"introduced": "1.0rc1", "fixed": "2.0.post1"}]}))
        self.bad(self.amend("H1", {"day": 1, "ranges": [{"introduced": "1.0.0-rc1", "fixed": None}]}))
        self.bad(self.amend("H1", {"day": 1, "ranges": [{"introduced": "1.0.0.0.0.0", "fixed": None}]}))

    def test_K1_introduced_must_be_older_than_fixed_in_the_ecosystems_order(self):
        self.world()
        self.bad(self.amend(body={"day": 1, "ranges": [{"introduced": "1.2.0", "fixed": "1.2.0"}]}))
        self.bad(self.amend(body={"day": 1, "ranges": [{"introduced": "1.10.0", "fixed": "1.9.0"}]}))
        self.ok(self.amend(body={"day": 1, "ranges": [{"introduced": "1.9.0", "fixed": "1.10.0"}]}))
        self.heron_advisory(day=1, ranges=[{"introduced": None, "fixed": "2.0"}])
        self.bad(self.amend("H1", {"day": 2, "ranges": [{"introduced": "1.0", "fixed": "1.0.0"}]}))   # same version in heron
        self.bad(self.amend("H1", {"day": 2, "ranges": [{"introduced": "1.0.post1", "fixed": "1.0"}]}))
        self.ok(self.amend("H1", {"day": 2, "ranges": [{"introduced": "1.0", "fixed": "1.0.post1"}]}))

    def test_K1_one_bad_range_refuses_the_whole_amendment(self):
        self.world()
        self.bad(self.amend(body={"day": 1, "ranges": [{"introduced": None, "fixed": "1.3.0"},
                                                       {"introduced": "2.0.0", "fixed": "1.0.0"}], "severity": 5}))
        a = self.adv_get()
        self.assertEqual((a["ranges"], a["severity"], a["amended_day"]), (R12, 75, None))
        self.assertEqual(self.day(), 0)

    def test_K1_bodies_that_are_not_objects(self):
        self.world()
        for raw in (b"", b"[]", b"null", b"{", b"1", b"\"x\"", b"true"):
            with self.subTest(raw=raw):
                self.bad(self.srv.request("POST", "/advisories/A1/amendments", FEED, raw=raw, key="kk"))
                self.bad(self.srv.request("POST", "/advisories/A1/withdrawal", FEED, raw=raw, key="kk"))
        self.assertEqual(self.adv_get()["amended_day"], None)

    def test_K1_withdrawal_body_is_day_only(self):
        self.world()
        for i, b in enumerate([{}, {"day": 1, "extra": 1}, {"day": 1, "severity": 5}, {"day": 1, "ranges": R12},
                               {"day": 1, "since": 0}, {"extra": 1}]):
            with self.subTest(i=i, body=b):
                self.bad(self.withdraw(body=b))
        self.assertEqual(self.adv_get()["withdrawn_day"], None)
        self.assertEqual(self.day(), 0)


class AmendEffects(K):
    def test_K1_amendment_answer_is_the_whole_record(self):
        self.world()
        st, body = self.amend(body={"day": 4, "ranges": R13, "severity": 85})
        self.assertEqual((st, body), (200, {"advisory": {
            "advisory_id": "A1", "ecosystem": "plain", "package": "libz", "ranges": R13, "severity": 85, "likelihood": 100,
            "published_day": 0, "exploited_day": None, "amended_day": 4, "withdrawn_day": None}}))
        self.assertEqual(self.get("/advisories/A1", OPS), (200, body))

    def test_K1_ranges_only_keeps_severity_and_severity_only_keeps_ranges(self):
        self.world()
        a = self.ok(self.amend(body={"day": 1, "ranges": R13}))
        self.assertEqual((a["ranges"], a["severity"], a["amended_day"]), (R13, 75, 1))
        a = self.ok(self.amend(body={"day": 2, "severity": 20}))
        self.assertEqual((a["ranges"], a["severity"], a["amended_day"]), (R13, 20, 2))

    def test_K1_amended_day_is_the_day_of_the_last_amendment(self):
        self.world()
        for d in (1, 3, 3, 7):
            a = self.ok(self.amend(body={"day": d, "severity": 10 + d}))
            self.assertEqual(a["amended_day"], d)
        self.assertEqual(self.adv_get()["amended_day"], 7)
        self.assertEqual(self.adv_get()["severity"], 17)

    def test_K1_amendment_equal_to_the_current_values_still_sets_amended_day(self):
        self.world()
        a = self.ok(self.amend(body={"day": 2, "ranges": R12, "severity": 75}))
        self.assertEqual((a["ranges"], a["severity"], a["amended_day"]), (R12, 75, 2))
        a = self.ok(self.amend(body={"day": 5, "severity": 75}))
        self.assertEqual(a["amended_day"], 5)

    def test_K1_amendment_leaves_the_other_fields_alone(self):
        self.world()
        self.ok(self.flag(day=1))
        a = self.ok(self.amend(body={"day": 2, "severity": 5}))
        self.assertEqual((a["advisory_id"], a["package"], a["ecosystem"], a["likelihood"], a["published_day"],
                          a["exploited_day"], a["withdrawn_day"]), ("A1", "libz", "plain", 100, 0, 1, None))

    def test_K1_amendment_touches_one_advisory_only(self):
        self.world()
        self.assertEqual(self.advisory(aid="A2", severity=10)[0], 201)
        self.ok(self.amend(body={"day": 1, "severity": 99}))
        b = self.adv_get("A2")
        self.assertEqual((b["severity"], b["amended_day"]), (10, None))

    def test_K1_every_advisory_record_carries_amended_day_and_withdrawn_day(self):
        self.world()
        st, body = self.advisory(aid="A2")
        self.assertEqual(st, 201)
        self.assertEqual(set(body["advisory"]), KEYS)
        self.assertEqual((body["advisory"]["amended_day"], body["advisory"]["withdrawn_day"]), (None, None))
        self.assertEqual(set(self.adv_get("A2")), KEYS)
        self.assertEqual(set(self.ok(self.flag("A2", day=1))), KEYS)
        self.assertEqual(set(self.ok(self.amend("A2", {"day": 2, "severity": 5}))), KEYS)
        self.assertEqual(set(self.ok(self.withdraw("A2", {"day": 3}))), KEYS)
        self.assertEqual(set(self.adv_get("A2")), KEYS)

    def test_K1_amended_ranges_expose_a_deployment_from_the_amendment_day(self):
        self.world()                                     # d2 runs 1.2.0, outside [1.0.0, 1.2.0)
        self.assertEqual([(e["deployment_id"], e["advisory_id"]) for e in self.exps()], [("d1", "A1")])
        self.ok(self.amend(body={"day": 5, "ranges": R13}))
        es = {e["deployment_id"]: e for e in self.exps()}
        self.assertEqual(sorted(es), ["d1", "d2"])
        self.assertEqual((es["d2"]["opened_day"], es["d2"]["fix_by"], es["d2"]["version"]), (5, 35, "1.2.0"))
        self.assertEqual((es["d1"]["opened_day"], es["d1"]["fix_by"]), (0, 30))             # unchanged: kept holding

    def test_K1_amended_ranges_that_no_longer_cover_a_deployment_close_its_exposure(self):
        self.world()
        self.ok(self.amend(body={"day": 3, "ranges": [{"introduced": "1.1.0", "fixed": "1.3.0"}]}))
        self.assertEqual([e["deployment_id"] for e in self.exps()], ["d2"])
        self.assertEqual(self.summary()["open_exposures"], 1)

    def test_K1_amended_severity_moves_fix_by_of_an_open_exposure(self):
        self.world()                                     # severity 75: fix_by = 0 + 30
        self.ok(self.amend(body={"day": 4, "severity": 95}))
        e = self.exps()[0]
        self.assertEqual((e["opened_day"], e["fix_by"]), (0, 7))
        self.ok(self.amend(body={"day": 5, "severity": 10}))
        e = self.exps()[0]
        self.assertEqual((e["opened_day"], e["fix_by"]), (0, 180))

    def test_K1_amended_severity_is_used_for_the_weight(self):
        self.world()
        self.assertEqual(self.summary()["risk"], 3 * 75)                                      # d1 criticality 3
        self.ok(self.amend(body={"day": 2, "severity": 40}))
        self.assertEqual(self.summary()["risk"], 3 * 40)

    def test_K1_amendment_takes_a_late_flag_into_account(self):
        self.world()
        self.ok(self.amend(body={"day": 1, "severity": 50}))
        self.ok(self.flag(day=2))
        self.assertTrue(self.exps()[0]["exploited"])
        self.assertEqual(self.summary()["risk"], 3 * 50 * 10)

    def test_K1_withdrawal_answer_and_record(self):
        self.world()
        st, body = self.withdraw(body={"day": 6})
        self.assertEqual((st, body), (200, {"advisory": {
            "advisory_id": "A1", "ecosystem": "plain", "package": "libz", "ranges": R12, "severity": 75, "likelihood": 100,
            "published_day": 0, "exploited_day": None, "amended_day": None, "withdrawn_day": 6}}))
        self.assertEqual(self.get("/advisories/A1", OPS), (200, body))

    def test_K1_withdrawal_keeps_amended_day_and_current_values(self):
        self.world()
        self.ok(self.amend(body={"day": 2, "ranges": R13, "severity": 12}))
        a = self.ok(self.withdraw(body={"day": 4}))
        self.assertEqual((a["ranges"], a["severity"], a["amended_day"], a["withdrawn_day"]), (R13, 12, 2, 4))

    def test_K1_withdrawn_advisory_exposes_nothing(self):
        self.world()
        self.assertEqual(len(self.exps()), 1)
        self.ok(self.withdraw(body={"day": 3}))
        self.assertEqual(self.exps(), [])
        s = self.summary()
        self.assertEqual((s["open_exposures"], s["overdue"], s["exploited_open"], s["risk"]), (0, 0, 0, 0))
        self.assertEqual(self.get("/exposures?deployment_id=d1", T1)[1], {"exposures": [], "has_more": False})

    def test_K1_withdrawal_leaves_other_advisories_exposed(self):
        self.world()
        self.assertEqual(self.advisory(aid="A2", severity=10)[0], 201)
        self.ok(self.withdraw(body={"day": 1}))
        self.assertEqual([(e["deployment_id"], e["advisory_id"]) for e in self.exps()], [("d1", "A2")])

    def test_K1_a_scan_after_withdrawal_opens_nothing_for_that_advisory(self):
        self.world()
        self.ok(self.withdraw(body={"day": 1}))
        self.assertEqual(self.scan(dep="d3", packages=(("libz", "1.0.0"),), day=2)[0], 200)
        self.assertEqual(self.exps(), [])

    def test_K1_the_advisory_stays_readable_after_withdrawal(self):
        self.world()
        self.ok(self.withdraw(body={"day": 1}))
        a = self.adv_get()
        self.assertEqual((a["withdrawn_day"], a["ranges"], a["severity"], a["advisory_id"]), (1, R12, 75, "A1"))


class Withdrawn(K):
    def test_K1_amend_withdraw_and_flag_on_a_withdrawn_advisory_are_409_withdrawn(self):
        self.world()
        self.ok(self.withdraw(body={"day": 1}))
        self.assertErr(self.amend(body={"day": 2, "severity": 5}), 409, "withdrawn")
        self.assertErr(self.withdraw(body={"day": 2}), 409, "withdrawn")
        self.assertErr(self.flag(day=2), 409, "withdrawn")
        self.assertErr(self.flag(day=2, since=1), 409, "withdrawn")
        a = self.adv_get()
        self.assertEqual((a["withdrawn_day"], a["amended_day"], a["exploited_day"]), (1, None, None))
        self.assertEqual(self.day(), 1)                          # refusals do not raise the day

    def test_K1_reposting_a_withdrawn_advisory_is_still_already_exists(self):
        self.world()
        self.ok(self.withdraw(body={"day": 1}))
        self.assertErr(self.advisory(day=2), 409, "already_exists")
        self.assertErr(self.advisory(aid="A1", ranges=R13, day=2), 409, "already_exists")

    def test_K1_withdrawn_on_the_same_day_as_the_withdrawal(self):
        self.world()
        self.ok(self.withdraw(body={"day": 0}))
        self.assertErr(self.amend(body={"day": 0, "severity": 5}), 409, "withdrawn")

    def test_K1_withdrawn_before_already_exploited(self):
        self.world()
        self.ok(self.flag(day=1))
        self.ok(self.withdraw(body={"day": 2}))
        self.assertErr(self.flag(day=3), 409, "withdrawn")                     # not already_exploited

    def test_K1_withdrawn_before_before_publication(self):
        self.world(published=5)
        self.ok(self.withdraw(body={"day": 6}))
        self.assertErr(self.flag(day=7, since=2), 409, "withdrawn")

    def test_K1_already_exploited_before_before_publication(self):
        self.world(published=5)
        self.ok(self.flag(day=6))
        self.assertErr(self.flag(day=7, since=2), 409, "already_exploited")

    def test_K1_stale_time_beats_withdrawn(self):
        self.world()
        self.ok(self.withdraw(body={"day": 5}))
        self.assertErr(self.amend(body={"day": 4, "severity": 5}), 409, "stale_time")
        self.assertErr(self.withdraw(body={"day": 4}), 409, "stale_time")
        self.assertErr(self.flag(day=4), 409, "stale_time")

    def test_K1_validation_beats_withdrawn(self):
        self.world()
        self.ok(self.withdraw(body={"day": 1}))
        self.bad(self.amend(body={"day": 2}))
        self.bad(self.withdraw(body={"day": 2, "x": 1}))
        self.bad(self.flag(day=2, since=5))


class Days(K):
    def test_K1_stale_time_for_amendment_and_withdrawal(self):
        self.world()
        self.assertEqual(self.release(package="other", version="1.0.0", day=10)[0], 201)
        self.assertErr(self.amend(body={"day": 9, "severity": 5}), 409, "stale_time")
        self.assertErr(self.withdraw(body={"day": 9}), 409, "stale_time")
        a = self.adv_get()
        self.assertEqual((a["severity"], a["amended_day"], a["withdrawn_day"]), (75, None, None))
        self.assertEqual(self.day(), 10)

    def test_K1_equal_day_is_fine(self):
        self.world()
        self.assertEqual(self.release(package="other", version="1.0.0", day=10)[0], 201)
        self.assertEqual(self.amend(body={"day": 10, "severity": 5})[0], 200)
        self.assertEqual(self.withdraw(body={"day": 10})[0], 200)

    def test_K1_success_raises_the_highest_day_and_refusals_do_not(self):
        self.world()
        self.assertEqual(self.amend(body={"day": 12, "severity": 5})[0], 200)
        self.assertEqual(self.day(), 12)
        self.bad(self.amend(body={"day": 50}))
        self.assertErr(self.amend("nope", {"day": 50, "severity": 1}), 404, "not_found")
        self.assertEqual(self.day(), 12)
        self.assertEqual(self.withdraw(body={"day": 20})[0], 200)
        self.assertEqual(self.day(), 20)
        self.assertErr(self.amend(body={"day": 50, "severity": 5}), 409, "withdrawn")
        self.assertEqual(self.day(), 20)

    def test_K1_flag_with_since_raises_the_day_by_the_flag_day(self):
        self.world()
        self.ok(self.flag(day=30, since=2))
        self.assertEqual(self.day(), 30)


class Retries(K):
    def test_K1_key_is_required_and_a_keyless_request_applies_nothing(self):
        self.world()
        for path, body in (("/advisories/A1/amendments", {"day": 1, "severity": 5}), ("/advisories/A1/withdrawal", {"day": 1})):
            for hdr in (None, "", "a" * 201):
                with self.subTest(path=path, key=hdr):
                    h = {"Idempotency-Key": hdr} if hdr is not None else {}
                    self.bad(self.srv.request("POST", path, FEED, body, headers=h))
        a = self.adv_get()
        self.assertEqual((a["severity"], a["amended_day"], a["withdrawn_day"]), (75, None, None))
        self.assertEqual(self.day(), 0)

    def test_K1_replay_returns_the_first_answer_after_later_changes(self):
        self.world()
        first = self.amend(body={"day": 1, "severity": 20}, key="AM1")
        self.assertEqual(first[0], 200)
        self.ok(self.amend(body={"day": 3, "severity": 99}))
        self.assertEqual(self.amend(body={"day": 1, "severity": 20}, key="AM1"), first)
        self.assertEqual(self.adv_get()["severity"], 99)
        w = self.withdraw(body={"day": 4}, key="WD1")
        self.assertEqual(w[0], 200)
        self.assertEqual(self.withdraw(body={"day": 4}, key="WD1"), w)
        self.assertEqual(self.amend(body={"day": 1, "severity": 20}, key="AM1"), first)   # even once withdrawn
        self.assertEqual(self.adv_get()["withdrawn_day"], 4)

    def test_K1_replay_changes_nothing(self):
        self.world()
        self.amend(body={"day": 1, "severity": 20}, key="AM2")
        self.release(package="other", version="1.0.0", day=5)
        self.amend(body={"day": 1, "severity": 20}, key="AM2")
        self.assertEqual(self.adv_get()["amended_day"], 1)
        self.assertEqual(self.day(), 5)

    def test_K1_replay_is_recognised_before_stale_time(self):
        self.world()
        first = self.amend(body={"day": 1, "severity": 20}, key="AM3")
        self.release(package="other", version="1.0.0", day=40)
        self.assertEqual(self.amend(body={"day": 1, "severity": 20}, key="AM3"), first)

    def test_K1_same_key_other_body_or_path_is_key_reuse(self):
        self.world()
        self.assertEqual(self.amend(body={"day": 1, "severity": 20}, key="K9")[0], 200)
        self.assertErr(self.amend(body={"day": 1, "severity": 21}, key="K9"), 409, "idempotency_key_reuse")
        self.assertErr(self.amend(body={"day": 2, "severity": 20}, key="K9"), 409, "idempotency_key_reuse")
        self.assertErr(self.amend(body={"day": 1, "ranges": R13}, key="K9"), 409, "idempotency_key_reuse")
        self.assertErr(self.withdraw(body={"day": 1}, key="K9"), 409, "idempotency_key_reuse")
        self.assertErr(self.flag(day=1, key="K9"), 409, "idempotency_key_reuse")
        self.assertEqual(self.advisory(aid="A2", severity=1, day=1)[0], 201)
        self.assertErr(self.amend("A2", {"day": 1, "severity": 20}, key="K9"), 409, "idempotency_key_reuse")
        self.assertErr(self.release(package="o", version="1.0.0", day=1, key="K9"), 409, "idempotency_key_reuse")

    def test_K1_body_key_order_does_not_matter(self):
        self.world()
        a = self.amend(body={"day": 1, "severity": 20, "ranges": R13}, key="K10")
        b = self.amend(body={"ranges": R13, "severity": 20, "day": 1}, key="K10")
        self.assertEqual(a, b)

    def test_K1_an_amendment_with_different_range_order_is_a_different_body(self):
        self.world()
        r2 = [{"introduced": "1.0.0", "fixed": "1.2.0"}, {"introduced": "1.3.0", "fixed": None}]
        self.assertEqual(self.amend(body={"day": 1, "ranges": r2}, key="K11")[0], 200)
        self.assertErr(self.amend(body={"day": 1, "ranges": list(reversed(r2))}, key="K11"), 409, "idempotency_key_reuse")

    def test_K1_422_is_not_stored_and_does_not_use_the_key(self):
        self.world()
        self.bad(self.amend(body={"day": 1}, key="K12"))
        self.assertEqual(self.amend(body={"day": 1, "severity": 7}, key="K12")[0], 200)
        self.bad(self.withdraw(body={"day": 2, "x": 1}, key="K13"))
        self.assertEqual(self.withdraw(body={"day": 2}, key="K13")[0], 200)

    def test_K1_403_and_unknown_advisory_404_are_not_stored(self):
        self.world()
        self.assertErr(self.amend(body={"day": 1, "severity": 7}, key="K14", token=OPS), 403, "forbidden")
        self.assertEqual(self.amend(body={"day": 1, "severity": 7}, key="K14")[0], 200)       # key still free for the feed
        self.assertErr(self.amend("A9", {"day": 1, "severity": 7}, key="K15"), 404, "not_found")
        self.assertEqual(self.advisory(aid="A9", day=1)[0], 201)
        self.assertEqual(self.amend("A9", {"day": 1, "severity": 7}, key="K15")[0], 200)       # not a replay of the 404

    def test_K1_stale_time_is_stored_and_replayed(self):
        self.world()
        self.release(package="other", version="1.0.0", day=10)
        first = self.amend(body={"day": 3, "severity": 7}, key="K16")
        self.assertErr(first, 409, "stale_time")
        self.assertEqual(self.amend(body={"day": 3, "severity": 7}, key="K16"), first)
        self.assertErr(self.amend(body={"day": 11, "severity": 7}, key="K16"), 409, "idempotency_key_reuse")

    def test_K1_withdrawn_refusal_is_stored_and_replayed(self):
        self.world()
        self.ok(self.withdraw(body={"day": 1}))
        first = self.amend(body={"day": 2, "severity": 7}, key="K17")
        self.assertErr(first, 409, "withdrawn")
        self.assertEqual(self.amend(body={"day": 2, "severity": 7}, key="K17"), first)
        self.assertEqual(self.day(), 1)

    def test_K1_keys_survive_a_token_change_of_the_feed(self):
        self.world()
        first = self.amend(body={"day": 1, "severity": 7}, key="K18")
        self.assertEqual(self.post("/tokens", OPS, {"role": "feed", "token": "feed-new", "day": 1})[0], 200)
        again = self.srv.request("POST", "/advisories/A1/amendments", "feed-new", {"day": 1, "severity": 7}, key="K18")
        self.assertEqual(again, first)

    def test_K1_amendments_survive_a_restart_with_their_replay(self):
        self.world()
        first = self.amend(body={"day": 1, "ranges": R13, "severity": 33}, key="K19")
        self.ok(self.withdraw(body={"day": 2}, key="K20"))
        self.restart()
        a = self.adv_get()
        self.assertEqual((a["ranges"], a["severity"], a["amended_day"], a["withdrawn_day"]), (R13, 33, 1, 2))
        self.assertEqual(self.amend(body={"day": 1, "ranges": R13, "severity": 33}, key="K19"), first)
        self.assertEqual(self.withdraw(body={"day": 2}, key="K20")[0], 200)
        self.assertErr(self.amend(body={"day": 3, "severity": 1}), 409, "withdrawn")

    def test_K1_amendments_and_withdrawals_survive_export_and_import(self):
        self.world()
        self.ok(self.amend(body={"day": 1, "ranges": R13, "severity": 33}))
        first = self.withdraw(body={"day": 2}, key="K21")
        st, doc = self.srv.request("GET", "/_test/export", timeout=10)
        self.assertEqual(st, 200)
        self.srv.reset()
        self.assertEqual(self.srv.request("POST", "/_test/import", body=doc, timeout=10)[0], 204)
        a = self.adv_get()
        self.assertEqual((a["ranges"], a["severity"], a["amended_day"], a["withdrawn_day"]), (R13, 33, 1, 2))
        self.assertEqual(self.withdraw(body={"day": 2}, key="K21"), first)
        self.assertErr(self.amend(body={"day": 3, "severity": 1}), 409, "withdrawn")
        self.assertEqual(self.exps(), [])


class FlagSince(K):
    def test_K1_since_sets_exploited_day(self):
        self.world()
        a = self.ok(self.flag(day=30, since=24))
        self.assertEqual(a["exploited_day"], 24)
        self.assertEqual(self.adv_get()["exploited_day"], 24)
        self.assertEqual(self.day(), 30)

    def test_K1_without_since_exploited_day_is_the_flag_day(self):
        self.world()
        self.assertEqual(self.ok(self.flag(day=9))["exploited_day"], 9)

    def test_K1_since_may_be_zero_or_equal_to_the_flag_day(self):
        self.world()
        self.assertEqual(self.ok(self.flag(day=5, since=0))["exploited_day"], 0)
        self.assertEqual(self.advisory(aid="A2", day=5)[0], 201)
        self.assertEqual(self.ok(self.flag("A2", day=5, since=5))["exploited_day"], 5)
        self.assertEqual(self.adv_get("A2")["exploited_day"], 5)

    def test_K1_since_must_be_an_integer_from_0_to_the_flag_day(self):
        self.world()
        for since in (6, 100, -1, 1.5, 1.0, "1", True, False, None, [1], {"a": 1}, "", "5"):
            with self.subTest(since=since):
                self.bad(self.flag(day=5, since=since))
        self.assertEqual(self.adv_get()["exploited_day"], None)
        self.assertEqual(self.day(), 0)

    def test_K1_flag_fields_are_day_and_since_only(self):
        self.world()
        for b in ({"day": 5, "since": 1, "extra": 1}, {"day": 5, "until": 1}, {"since": 1}, {}):
            with self.subTest(body=b):
                self.bad(self.post("/advisories/A1/exploited", FEED, b))

    def test_K1_since_before_publication_is_409_before_publication(self):
        self.world(published=5)
        self.assertErr(self.flag(day=9, since=4), 409, "before_publication")
        self.assertErr(self.flag(day=9, since=0), 409, "before_publication")
        a = self.adv_get()
        self.assertEqual(a["exploited_day"], None)
        self.assertEqual(self.day(), 5)                                  # a refusal does not raise the day

    def test_K1_since_equal_to_the_published_day_is_fine(self):
        self.world(published=5)
        self.assertEqual(self.ok(self.flag(day=9, since=5))["exploited_day"], 5)

    def test_K1_since_after_publication_is_fine(self):
        self.world(published=5)
        self.assertEqual(self.ok(self.flag(day=9, since=7))["exploited_day"], 7)

    def test_K1_flag_day_below_the_highest_day_is_stale_time_even_without_since(self):
        self.world(published=5)
        self.assertErr(self.flag(day=3), 409, "stale_time")
        self.assertEqual(self.adv_get()["exploited_day"], None)

    def test_K1_already_exploited_is_still_409(self):
        self.world()
        self.ok(self.flag(day=3, since=1))
        self.assertErr(self.flag(day=4), 409, "already_exploited")
        self.assertErr(self.flag(day=4, since=2), 409, "already_exploited")
        self.assertEqual(self.adv_get()["exploited_day"], 1)

    def test_K1_stale_time_beats_before_publication_and_already_exploited(self):
        self.world(published=5)
        self.ok(self.flag(day=8, since=6))
        self.assertErr(self.flag(day=7, since=1), 409, "stale_time")

    def test_K1_422_for_since_beats_stale_time(self):
        self.world()
        self.release(package="other", version="1.0.0", day=10)
        self.bad(self.flag(day=3, since=4))

    def test_K1_unknown_advisory_404_before_since_is_checked(self):
        self.world()
        self.assertErr(self.flag("nope", day=5, since=9), 404, "not_found")

    def test_K1_flag_is_feed_only(self):
        self.world()
        for tok in (SCANNER, T1, OPS):
            self.assertErr(self.flag(day=1, since=0, token=tok), 403, "forbidden")

    def test_K1_exploited_since_makes_the_exposure_exploited_and_weighs_it_from_since(self):
        self.world()
        self.release(package="other", version="1.0.0", day=30)
        self.ok(self.flag(day=30, since=24))
        e = self.exps()[0]
        self.assertTrue(e["exploited"])
        self.assertEqual(self.summary()["exploited_open"], 1)
        # d1: opened 0, fix_by 30 (not overdue on day 30); exploited since 24 <= 30: weight x10
        self.assertEqual(self.summary()["risk"], 3 * 75 * 10)

    def test_K1_since_replay_and_reuse(self):
        self.world()
        first = self.flag(day=5, since=2, key="F1")
        self.assertEqual(first[0], 200)
        self.assertEqual(self.flag(day=5, since=2, key="F1"), first)
        self.assertErr(self.flag(day=5, since=3, key="F1"), 409, "idempotency_key_reuse")
        self.assertErr(self.flag(day=5, key="F1"), 409, "idempotency_key_reuse")

    def test_K1_before_publication_refusal_is_stored_and_replayed(self):
        self.world(published=5)
        first = self.flag(day=9, since=1, key="F2")
        self.assertErr(first, 409, "before_publication")
        self.assertEqual(self.flag(day=9, since=1, key="F2"), first)
        self.assertEqual(self.ok(self.flag(day=9, since=6, key="F3"))["exploited_day"], 6)

    def test_K1_already_exploited_refusal_is_stored_and_replayed(self):
        self.world()
        self.ok(self.flag(day=1))
        first = self.flag(day=2, key="F4")
        self.assertErr(first, 409, "already_exploited")
        self.assertEqual(self.flag(day=2, key="F4"), first)

    def test_K1_since_survives_a_restart(self):
        self.world()
        first = self.flag(day=8, since=3, key="F5")
        self.restart()
        self.assertEqual(self.adv_get()["exploited_day"], 3)
        self.assertEqual(self.flag(day=8, since=3, key="F5"), first)

    def test_K1_flag_record_carries_amended_and_withdrawn_day(self):
        self.world()
        self.ok(self.amend(body={"day": 1, "severity": 40}))
        a = self.ok(self.flag(day=2, since=1))
        self.assertEqual((a["amended_day"], a["withdrawn_day"], a["severity"], a["exploited_day"]), (1, None, 40, 1))


if __name__ == "__main__":
    unittest.main()
