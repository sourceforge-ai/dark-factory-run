"""Stage 4, item K4 (verifier): POST /acceptances and accepted risk (stage-4.md "Accepted risk"), HTTP black-box.

Decisions taken from the lead's handoff: team (own deployments) and ops may accept, feed and scanner may not; the
body is exactly {deployment_id, advisory_id, until, day}; 201 {"acceptance": {deployment_id, advisory_id, from, until}}
with from = day; 404 for an unknown or another team's deployment, then 409 not_exposed when the deployment has no
open exposure to that advisory then; stale_time as for other requests; idempotent as §12 (a refusal after the key
check is stored, a 422 is not); an acceptance covers the days from..until and a later new exposure of the pair.
Run: cd stage-4 && python -m unittest tests.test_acceptances
"""
import itertools
import shutil
import tempfile
import unittest

from tests.helpers import FEED, OPS, SCANNER, T1, T2, Server, ServerCase

TICKS = itertools.count(1)


class Acc(ServerCase):
    def accept(self, dep="d1", adv="A1", until=40, day=2, token=OPS, key=None):
        return self.post("/acceptances", token, {"deployment_id": dep, "advisory_id": adv, "until": until, "day": day}, key)

    def tick(self, day):
        self.assertEqual(self.release("tick", "%d.0.0" % next(TICKS), day)[0], 201)

    def seed_exposed(self, severity=75, scan_day=1, adv_id="A1"):
        """libz 1.0.0 and 1.2.0 released on day 0, an advisory on libz below 1.2.0, d1 scans 1.0.0 on scan_day."""
        for v in ("1.0.0", "1.2.0"):
            self.assertEqual(self.release("libz", v)[0], 201)
        self.assertEqual(self.advisory(adv_id, severity=severity)[0], 201)
        self.assertEqual(self.scan("d1", (("libz", "1.0.0"),), day=scan_day)[0], 200)

    def exps(self, query="", token=OPS):
        st, body = self.get("/exposures" + query, token)
        self.assertEqual(st, 200, body)
        return body["exposures"]

    def one(self, as_of=None, dep="d1", adv="A1"):
        q = "?limit=500" + ("" if as_of is None else "&as_of=%d" % as_of)
        found = [e for e in self.exps(q) if (e["deployment_id"], e["advisory_id"]) == (dep, adv)]
        self.assertEqual(len(found), 1, found)
        return found[0]

    def summ(self, as_of=None):
        st, body = self.get("/summary" + ("" if as_of is None else "?as_of=%d" % as_of), OPS)
        self.assertEqual(st, 200, body)
        return body

    def ok(self, resp):
        self.assertEqual(resp[0], 201, resp[1])
        return resp[1]["acceptance"]

    def bad(self, resp):
        self.assertErr(resp, 422, "validation_failed")


class Request(Acc):
    def test_K4_ops_accepts_and_the_answer_has_exactly_the_documented_shape(self):
        self.seed_exposed()
        st, body = self.accept(until=40, day=12)
        self.assertEqual((st, body), (201, {"acceptance": {"deployment_id": "d1", "advisory_id": "A1", "from": 12, "until": 40}}))

    def test_K4_a_team_accepts_for_its_own_deployment(self):
        self.seed_exposed()
        self.assertEqual(self.accept(token=T1, until=9, day=2),
                         (201, {"acceptance": {"deployment_id": "d1", "advisory_id": "A1", "from": 2, "until": 9}}))

    def test_K4_until_equal_to_day_is_allowed(self):
        self.seed_exposed()
        self.assertEqual(self.ok(self.accept(until=2, day=2)), {"deployment_id": "d1", "advisory_id": "A1", "from": 2, "until": 2})

    def test_K4_feed_and_scanner_are_forbidden(self):
        self.seed_exposed()
        for tok in (FEED, SCANNER):
            self.assertErr(self.accept(token=tok), 403, "forbidden")

    def test_K4_unknown_token_is_401(self):
        self.assertErr(self.accept(token="bogus"), 401, "unauthenticated")
        self.assertErr(self.srv.request("POST", "/acceptances", None, {"deployment_id": "d1", "advisory_id": "A1", "until": 3, "day": 0},
                                        key="k1"), 401, "unauthenticated")

    def test_K4_role_is_checked_before_ids_and_body(self):
        self.assertErr(self.post("/acceptances", FEED, {"deployment_id": "nope"}), 403, "forbidden")
        self.assertErr(self.post("/acceptances", SCANNER, {}), 403, "forbidden")

    def test_K4_a_team_cannot_see_another_teams_deployment(self):
        self.seed_exposed()
        self.assertEqual(self.scan("d3", (("libz", "1.0.0"),), day=1)[0], 200)
        self.assertErr(self.accept(dep="d3", token=T1), 404, "not_found")
        self.assertErr(self.accept(dep="d1", token=T2), 404, "not_found")
        self.assertEqual(self.accept(dep="d3", token=T2)[0], 201)

    def test_K4_unknown_deployment_is_404(self):
        self.seed_exposed()
        self.assertErr(self.accept(dep="nope"), 404, "not_found")
        self.assertErr(self.accept(dep="nope", token=T1), 404, "not_found")

    def test_K4_404_comes_before_not_exposed(self):
        self.assertErr(self.accept(dep="nope", adv="nothing"), 404, "not_found")
        self.assertErr(self.accept(dep="d3", adv="A1", token=T1), 404, "not_found")

    def test_K4_not_exposed_when_nothing_is_open(self):
        self.seed_exposed()
        self.assertErr(self.accept(dep="d2"), 409, "not_exposed")

    def test_K4_not_exposed_for_an_unknown_advisory(self):
        self.seed_exposed()
        self.assertErr(self.accept(adv="ZZZ"), 409, "not_exposed")

    def test_K4_not_exposed_when_the_deployment_does_not_run_the_package(self):
        self.seed_exposed()
        self.assertEqual(self.release("other", "1.0.0", day=1)[0], 201)
        self.assertEqual(self.advisory("A2", "other", [{"introduced": None, "fixed": None}], day=1)[0], 201)
        self.assertErr(self.accept(adv="A2"), 409, "not_exposed")

    def test_K4_not_exposed_when_the_version_is_outside_the_ranges(self):
        for v in ("1.0.0", "1.2.0"):
            self.release("libz", v)
        self.advisory()
        self.scan("d1", (("libz", "1.2.0"),), day=1)
        self.assertErr(self.accept(), 409, "not_exposed")

    def test_K4_not_exposed_after_the_exposure_closed(self):
        self.seed_exposed()
        self.assertEqual(self.scan("d1", (("libz", "1.2.0"),), day=3)[0], 200)
        self.assertErr(self.accept(until=10, day=4), 409, "not_exposed")

    def test_K4_not_exposed_before_the_exposure_opens(self):
        for v in ("1.0.0", "1.2.0"):
            self.release("libz", v)
        self.advisory(day=0)
        self.assertErr(self.accept(until=10, day=1), 409, "not_exposed")
        self.scan("d1", (("libz", "1.0.0"),), day=2)
        self.assertEqual(self.accept(until=10, day=2)[0], 201)

    def test_K4_not_exposed_for_a_withdrawn_advisory(self):
        self.seed_exposed()
        st, body = self.post("/advisories/A1/withdrawal", FEED, {"day": 2})
        self.assertEqual(st, 200, body)
        self.assertErr(self.accept(until=10, day=3), 409, "not_exposed")

    def test_K4_not_exposed_does_not_change_anything(self):
        self.seed_exposed()
        self.assertErr(self.accept(dep="d2", until=99, day=50), 409, "not_exposed")
        self.assertEqual(self.summ()["day"], 1)
        self.assertEqual(self.release("libz", "1.3.0", day=2)[0], 201)

    def test_K4_stale_time_for_a_day_below_the_highest(self):
        self.seed_exposed()
        self.tick(5)
        self.assertErr(self.accept(until=9, day=4), 409, "stale_time")
        self.assertEqual(self.one()["accepted_until"], None)
        self.assertEqual(self.accept(until=9, day=5)[0], 201)

    def test_K4_stale_time_comes_before_not_exposed(self):
        self.seed_exposed()
        self.tick(5)
        self.assertErr(self.accept(dep="d2", until=9, day=4), 409, "stale_time")

    def test_K4_an_acceptance_raises_the_highest_day(self):
        self.seed_exposed()
        self.assertEqual(self.accept(until=30, day=8)[0], 201)
        self.assertErr(self.release("libz", "1.3.0", day=7), 409, "stale_time")
        self.assertEqual(self.summ()["day"], 8)

    def test_K4_a_refused_acceptance_does_not_raise_the_day(self):
        self.seed_exposed()
        self.assertEqual(self.accept(dep="d2", until=30, day=9)[0], 409)
        self.assertEqual(self.accept(until=3, day=9)[0], 422)
        self.assertEqual(self.summ()["day"], 1)

    def test_K4_a_second_acceptance_of_the_same_exposure_is_allowed(self):
        self.seed_exposed()
        self.assertEqual(self.accept(until=10, day=2)[0], 201)
        self.assertEqual(self.accept(until=20, day=3)[0], 201)
        self.assertEqual(self.accept(until=20, day=3)[0], 201)

    def test_K4_a_second_acceptance_when_already_accepted_is_not_not_exposed(self):
        self.seed_exposed()
        self.accept(until=50, day=2)
        self.assertEqual(self.accept(until=60, day=60)[0], 201)  # even after the first one ran out


class Validation(Acc):
    def setUp(self):
        super().setUp()
        self.seed_exposed()

    def raw(self, body, token=OPS):
        return self.post("/acceptances", token, body)

    def full(self, **kw):
        b = {"deployment_id": "d1", "advisory_id": "A1", "until": 9, "day": 2}
        b.update(kw)
        return b

    def test_K4_until_below_day_refused(self):
        self.bad(self.accept(until=1, day=2))
        self.bad(self.accept(until=0, day=5))

    def test_K4_until_of_wrong_type(self):
        for v in (True, False, 5.5, 9.0, "9", None, [9], {"x": 1}):
            with self.subTest(until=v):
                self.bad(self.raw(self.full(until=v)))

    def test_K4_negative_day_and_wrong_type_day(self):
        for v in (-1, True, 2.0, "2", None):
            with self.subTest(day=v):
                self.bad(self.raw(self.full(day=v)))

    def test_K4_negative_until_refused(self):
        self.bad(self.raw(self.full(until=-3, day=0)))

    def test_K4_missing_fields_refused(self):
        for k in ("deployment_id", "advisory_id", "until", "day"):
            with self.subTest(missing=k):
                b = self.full()
                del b[k]
                self.bad(self.raw(b))

    def test_K4_unknown_fields_refused(self):
        self.bad(self.raw(self.full(extra=1)))
        self.bad(self.raw(self.full(**{"from": 2})))
        self.bad(self.raw(self.full(note="x")))

    def test_K4_ids_of_wrong_type_or_shape(self):
        for k in ("deployment_id", "advisory_id"):
            for v in (None, 3, True, [], "", "bad id", "x" * 65, "a/b"):
                with self.subTest(field=k, value=v):
                    self.bad(self.raw(self.full(**{k: v})))

    def test_K4_not_a_json_object(self):
        import json
        for i, b in enumerate(([], "x", 3, None)):
            with self.subTest(body=b):
                st, resp = self.srv.request("POST", "/acceptances", OPS, raw=json.dumps(b).encode(), key="kj%d" % i)
                self.assertEqual((st, resp["error"]["code"]), (422, "validation_failed"))

    def test_K4_malformed_body(self):
        st, resp = self.srv.request("POST", "/acceptances", OPS, raw=b"{nope", key="kmal")
        self.assertEqual((st, resp["error"]["code"]), (422, "validation_failed"))
        st, resp = self.srv.request("POST", "/acceptances", OPS, raw=b"", key="kempty")
        self.assertEqual((st, resp["error"]["code"]), (422, "validation_failed"))

    def test_K4_the_idempotency_key_is_required(self):
        for h in (None, ""):
            st, resp = self.srv.request("POST", "/acceptances", OPS, self.full(), headers=({"Idempotency-Key": h} if h is not None else None))
            self.assertEqual((st, resp["error"]["code"]), (422, "validation_failed"), h)
        st, resp = self.srv.request("POST", "/acceptances", OPS, self.full(), key="k" * 201)
        self.assertEqual((st, resp["error"]["code"]), (422, "validation_failed"))

    def test_K4_body_is_checked_before_the_state(self):
        self.bad(self.raw(self.full(deployment_id="nope", until=0, day=5)))
        self.bad(self.raw(self.full(advisory_id="ZZZ", until="x")))

    def test_K4_422_is_not_stored_with_its_key(self):
        st, resp = self.srv.request("POST", "/acceptances", OPS, self.full(until=1), key="kreuse")
        self.assertEqual(st, 422)
        st, resp = self.srv.request("POST", "/acceptances", OPS, self.full(until=9), key="kreuse")
        self.assertEqual((st, resp["acceptance"]["until"]), (201, 9))

    def test_K4_a_422_changes_nothing(self):
        self.bad(self.accept(until=1, day=2))
        self.assertEqual(self.one()["accepted_until"], None)


class Retries(Acc):
    def setUp(self):
        super().setUp()
        self.seed_exposed()

    def test_K4_same_key_same_body_replays_exactly_and_creates_one_acceptance(self):
        first = self.accept(until=30, day=2, key="r1")
        self.assertEqual(first[0], 201)
        self.assertEqual(self.accept(until=30, day=2, key="r1"), first)
        self.assertEqual(self.accept(until=30, day=2, key="r1"), first)
        self.assertEqual(self.one()["accepted_until"], 30)

    def test_K4_same_key_other_body_is_key_reuse(self):
        self.ok(self.accept(until=30, day=2, key="r1"))
        self.assertErr(self.accept(until=31, day=2, key="r1"), 409, "idempotency_key_reuse")
        self.assertErr(self.accept(dep="d2", until=30, day=2, key="r1"), 409, "idempotency_key_reuse")
        self.assertErr(self.accept(adv="A9", until=30, day=2, key="r1"), 409, "idempotency_key_reuse")
        self.assertErr(self.accept(until=30, day=3, key="r1"), 409, "idempotency_key_reuse")

    def test_K4_same_key_on_a_different_path_is_key_reuse(self):
        self.ok(self.accept(until=30, day=2, key="r1"))
        st, body = self.post("/plans", OPS, {"day": 2, "slots": 1}, "r1")
        self.assertEqual((st, body["error"]["code"]), (409, "idempotency_key_reuse"))

    def test_K4_replay_comes_before_stale_time(self):
        first = self.accept(until=30, day=2, key="r1")
        self.tick(9)
        self.assertEqual(self.accept(until=30, day=2, key="r1"), first)

    def test_K4_replay_of_a_refused_not_exposed_stays_refused(self):
        first = self.accept(dep="d2", until=30, day=2, key="r1")
        self.assertEqual(first[0], 409)
        self.assertEqual(self.scan("d2", (("libz", "1.0.0"),), day=3)[0], 200)
        self.assertEqual(self.accept(dep="d2", until=30, day=2, key="r1"), first)
        self.assertEqual(self.accept(dep="d2", until=30, day=3, key="r2")[0], 201)

    def test_K4_replay_of_a_refused_stale_time_stays_refused(self):
        self.tick(6)
        first = self.accept(until=30, day=3, key="r1")
        self.assertErr(first, 409, "stale_time")
        self.assertEqual(self.accept(until=30, day=3, key="r1"), first)

    def test_K4_replay_of_a_404_stays_404(self):
        first = self.accept(dep="nope", until=30, day=2, key="r1")
        self.assertErr(first, 404, "not_found")
        self.assertEqual(self.accept(dep="nope", until=30, day=2, key="r1"), first)

    def test_K4_keys_are_scoped_to_the_caller(self):
        a = self.accept(token=OPS, until=30, day=2, key="same")
        b = self.accept(token=T1, until=30, day=2, key="same")
        self.assertEqual((a[0], b[0]), (201, 201))

    def test_K4_a_team_keeps_its_keys_with_a_new_token(self):
        first = self.accept(token=T1, until=30, day=2, key="r1")
        self.assertEqual(self.post("/tokens", OPS, {"team_id": "t1", "token": "fresh-t1", "day": 2})[0], 200)
        self.assertEqual(self.accept(token="fresh-t1", until=30, day=2, key="r1"), first)


class Reading(Acc):
    def test_K4_every_exposure_carries_accepted_until_null_before_any_acceptance(self):
        self.seed_exposed()
        e = self.one()
        self.assertIn("accepted_until", e)
        self.assertIsNone(e["accepted_until"])
        self.assertIsNone(self.one(as_of=1)["accepted_until"])

    def test_K4_accepted_until_is_the_until_while_covered(self):
        self.seed_exposed()
        self.ok(self.accept(until=40, day=3))
        e = self.one()
        self.assertEqual((e["accepted_until"], e["overdue"]), (40, False))
        self.assertEqual(e["opened_day"], 1)

    def test_K4_the_exposure_stays_open_and_listed(self):
        self.seed_exposed()
        self.ok(self.accept(until=40, day=3))
        self.assertEqual([(e["deployment_id"], e["advisory_id"]) for e in self.exps()], [("d1", "A1")])
        self.assertEqual(self.summ()["open_exposures"], 1)

    def test_K4_weight_is_zero_in_the_summary(self):
        self.seed_exposed()
        self.assertEqual(self.summ()["risk"], 3 * 75)
        self.ok(self.accept(until=40, day=3))
        self.assertEqual(self.summ(), {"day": 3, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 0})

    def test_K4_other_exposures_keep_their_weight(self):
        self.seed_exposed()
        self.assertEqual(self.scan("d2", (("libz", "1.0.0"),), day=1)[0], 200)  # crit 2
        self.ok(self.accept(dep="d1", until=40, day=3))
        self.assertEqual(self.summ(), {"day": 3, "open_exposures": 2, "overdue": 0, "exploited_open": 0, "risk": 2 * 75})
        self.assertIsNone(self.one(dep="d2")["accepted_until"])
        self.assertEqual(self.one(dep="d1")["accepted_until"], 40)

    def test_K4_only_the_accepted_advisory_is_accepted(self):
        self.seed_exposed()
        self.assertEqual(self.advisory("A2", severity=40, day=1)[0], 201)
        self.ok(self.accept(adv="A1", until=40, day=3))
        self.assertEqual(self.one(adv="A1")["accepted_until"], 40)
        self.assertIsNone(self.one(adv="A2")["accepted_until"])
        self.assertEqual(self.summ()["risk"], 3 * 40)

    def test_K4_exploited_exposure_still_counts_as_exploited_open_with_weight_zero(self):
        self.seed_exposed()
        self.assertEqual(self.post("/advisories/A1/exploited", FEED, {"day": 2})[0], 200)
        self.assertEqual(self.summ()["risk"], 3 * 75 * 10)
        self.ok(self.accept(until=40, day=3))
        e = self.one()
        self.assertEqual((e["exploited"], e["accepted_until"]), (True, 40))
        self.assertEqual(self.summ(), {"day": 3, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 0})

    def test_K4_an_accepted_exposure_past_fix_by_is_not_overdue(self):
        self.seed_exposed(severity=95)  # opened 1, fix_by 8
        self.ok(self.accept(until=20, day=3))
        self.tick(12)
        e = self.one()
        self.assertEqual((e["fix_by"], e["accepted_until"], e["overdue"]), (8, 20, False))
        self.assertEqual(self.summ(), {"day": 12, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 0})

    def test_K4_after_until_it_is_overdue_and_weighted_again(self):
        self.seed_exposed(severity=95)  # opened 1, fix_by 8
        self.ok(self.accept(until=10, day=3))
        self.tick(11)
        e = self.one()
        self.assertEqual((e["accepted_until"], e["overdue"]), (None, True))
        self.assertEqual(self.summ(), {"day": 11, "open_exposures": 1, "overdue": 1, "exploited_open": 0, "risk": 3 * 95 * 5})

    def test_K4_until_is_inclusive(self):
        self.seed_exposed(severity=95)
        self.ok(self.accept(until=10, day=3))
        self.tick(10)
        self.assertEqual((self.one()["accepted_until"], self.summ()["risk"]), (10, 0))
        self.tick(11)
        self.assertEqual((self.one()["accepted_until"], self.summ()["risk"]), (None, 3 * 95 * 5))

    def test_K4_as_of_reads_follow_the_interval(self):
        self.seed_exposed(severity=95)  # opened 1, fix_by 8, crit 3
        self.ok(self.accept(until=10, day=3))
        self.tick(11)
        expect = {1: (None, 285, 0), 2: (None, 285, 0), 3: (10, 0, 0), 5: (10, 0, 0), 8: (10, 0, 0), 9: (10, 0, 0),
                  10: (10, 0, 0), 11: (None, 1425, 1)}
        for d, (au, risk, overdue) in expect.items():
            with self.subTest(as_of=d):
                e = self.one(as_of=d)
                self.assertEqual((e["accepted_until"], e["overdue"]), (au, bool(overdue)))
                s = self.summ(d)
                self.assertEqual((s["day"], s["open_exposures"], s["overdue"], s["risk"]), (d, 1, overdue, risk))

    def test_K4_as_of_before_from_shows_null_and_normal_weight(self):
        self.seed_exposed()
        self.tick(5)
        self.ok(self.accept(until=40, day=12))
        self.assertEqual(self.one(as_of=11)["accepted_until"], None)
        self.assertEqual(self.summ(11)["risk"], 3 * 75)
        self.assertEqual(self.one(as_of=12)["accepted_until"], 40)
        self.assertEqual(self.summ(12)["risk"], 0)

    def test_K4_highest_until_among_the_acceptances_covering_the_day(self):
        self.seed_exposed()
        self.ok(self.accept(until=6, day=3))
        self.ok(self.accept(until=9, day=4))
        self.ok(self.accept(until=5, day=4))
        self.tick(12)
        for d, want in ((2, None), (3, 6), (4, 9), (5, 9), (6, 9), (7, 9), (9, 9), (10, None), (12, None)):
            with self.subTest(as_of=d):
                self.assertEqual(self.one(as_of=d)["accepted_until"], want)

    def test_K4_a_longer_earlier_acceptance_wins_over_a_shorter_later_one(self):
        self.seed_exposed()
        self.ok(self.accept(until=30, day=3))
        self.ok(self.accept(until=8, day=4))
        self.tick(6)
        self.assertEqual(self.one()["accepted_until"], 30)

    def test_K4_a_gap_between_acceptances_is_not_covered(self):
        self.seed_exposed()
        self.ok(self.accept(until=4, day=3))
        self.ok(self.accept(until=9, day=7))
        self.tick(10)
        for d, want in ((3, 4), (4, 4), (5, None), (6, None), (7, 9), (9, 9), (10, None)):
            with self.subTest(as_of=d):
                self.assertEqual(self.one(as_of=d)["accepted_until"], want)

    def test_K4_acceptance_covers_a_later_new_exposure_of_the_same_pair(self):
        self.seed_exposed()
        self.ok(self.accept(until=40, day=3))
        self.assertEqual(self.scan("d1", (("libz", "1.2.0"),), day=5)[0], 200)
        self.assertEqual(self.exps(), [])
        self.assertEqual(self.scan("d1", (("libz", "1.0.0"),), day=8)[0], 200)
        e = self.one()
        self.assertEqual((e["opened_day"], e["accepted_until"], e["overdue"]), (8, 40, False))
        self.assertEqual(self.summ()["risk"], 0)
        self.assertEqual(self.summ()["open_exposures"], 1)

    def test_K4_a_later_new_exposure_after_until_is_not_accepted(self):
        self.seed_exposed()
        self.ok(self.accept(until=6, day=3))
        self.scan("d1", (("libz", "1.2.0"),), day=5)
        self.scan("d1", (("libz", "1.0.0"),), day=8)
        e = self.one()
        self.assertEqual((e["opened_day"], e["accepted_until"]), (8, None))
        self.assertEqual(self.summ()["risk"], 3 * 75)

    def test_K4_acceptance_does_not_move_fix_by_or_opened_day(self):
        self.seed_exposed()
        before = self.one()
        self.ok(self.accept(until=40, day=3))
        after = self.one()
        self.assertEqual({k: v for k, v in after.items() if k != "accepted_until"},
                         {k: v for k, v in before.items() if k != "accepted_until"})

    def test_K4_acceptance_on_one_deployment_leaves_the_other_runs_alone(self):
        self.seed_exposed()
        self.scan("d2", (("libz", "1.0.0"),), day=1)
        self.ok(self.accept(dep="d2", until=40, day=3))
        self.assertEqual(self.one(dep="d1")["accepted_until"], None)
        self.assertEqual(self.one(dep="d2")["accepted_until"], 40)

    def test_K4_a_team_sees_accepted_until_on_its_own_exposures(self):
        self.seed_exposed()
        self.ok(self.accept(token=T1, until=40, day=3))
        es = self.exps("?limit=500", T1)
        self.assertEqual([(e["deployment_id"], e["accepted_until"]) for e in es], [("d1", 40)])

    def test_K4_ops_accepts_and_the_team_sees_it(self):
        self.seed_exposed()
        self.ok(self.accept(token=OPS, until=17, day=3))
        self.assertEqual(self.exps("?limit=500", T1)[0]["accepted_until"], 17)

    def test_K4_accepted_exposure_keeps_the_other_record_fields(self):
        self.seed_exposed()
        self.ok(self.accept(until=40, day=3))
        e = self.one()
        self.assertEqual(set(e), {"deployment_id", "advisory_id", "ecosystem", "package", "version", "via", "opened_day",
                                  "fix_by", "exploited", "overdue", "accepted_until"})

    def test_K4_summary_fields_are_unchanged(self):
        self.seed_exposed()
        self.ok(self.accept(until=40, day=3))
        self.assertEqual(set(self.summ()), {"day", "open_exposures", "overdue", "exploited_open", "risk"})

    def test_K4_acceptance_by_exposure_across_ecosystems(self):
        self.assertEqual(self.post("/releases", FEED, {"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 0})[0], 201)
        self.assertEqual(self.post("/advisories", FEED, {"advisory_id": "H1", "ecosystem": "heron", "package": "libz",
                                                         "ranges": [{"introduced": None, "fixed": None}], "severity": 50,
                                                         "likelihood": 10, "day": 0})[0], 201)
        self.assertEqual(self.post("/deployments/d1/scans", SCANNER, {"day": 1, "packages": [
            {"ecosystem": "heron", "package": "libz", "version": "1.0.0"}]})[0], 200)
        self.ok(self.accept(adv="H1", until=40, day=2))
        e = self.exps("?limit=500&ecosystem=heron")[0]
        self.assertEqual((e["advisory_id"], e["accepted_until"], e["version"]), ("H1", 40, "1.0.0"))


class Plans(Acc):
    def setUp(self):
        super().setUp()
        self.seed_exposed(scan_day=0)  # d1 windows [0, 3]

    def upgrades(self, day, slots=5):
        st, body = self.plan(day=day, slots=slots)
        self.assertEqual(st, 201, body)
        return body["plan"]["upgrades"]

    def test_K4_without_an_acceptance_the_plan_upgrades(self):
        self.assertEqual(self.upgrades(3), [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.2.0"}])

    def test_K4_an_exposure_accepted_on_the_plan_day_is_left_off(self):
        self.ok(self.accept(until=3, day=1))
        self.assertEqual(self.upgrades(3), [])

    def test_K4_acceptance_made_the_same_day_before_the_plan_counts(self):
        self.ok(self.accept(until=9, day=3))
        self.assertEqual(self.upgrades(3), [])

    def test_K4_acceptance_ending_before_the_plan_day_does_not_count(self):
        self.ok(self.accept(until=2, day=1))
        self.assertEqual(len(self.upgrades(3)), 1)

    def test_K4_other_exposures_of_the_deployment_are_still_planned(self):
        self.assertEqual(self.release("other", "1.0.0")[0], 201)
        self.assertEqual(self.release("other", "2.0.0")[0], 201)
        self.assertEqual(self.advisory("A2", "other", [{"introduced": None, "fixed": "2.0.0"}], severity=60)[0], 201)
        self.assertEqual(self.scan("d1", (("libz", "1.0.0"), ("other", "1.0.0")), day=1)[0], 200)
        self.ok(self.accept(adv="A1", until=9, day=2))
        self.assertEqual(self.upgrades(3), [{"deployment_id": "d1", "ecosystem": "plain", "package": "other", "version": "2.0.0"}])

    def test_K4_other_deployments_are_still_planned(self):
        self.assertEqual(self.scan("d3", (("libz", "1.0.0"),), day=0)[0], 200)
        self.ok(self.accept(dep="d1", until=9, day=2))
        self.assertEqual(self.upgrades(3), [{"deployment_id": "d3", "ecosystem": "plain", "package": "libz", "version": "1.2.0"}])

    def test_K4_a_plan_on_a_day_after_until_upgrades_again(self):
        self.ok(self.accept(until=3, day=1))
        self.assertEqual(self.upgrades(3), [])
        self.assertEqual(len(self.upgrades(10)), 1)

    def test_K4_a_slot_is_not_wasted_on_an_accepted_exposure(self):
        self.scan("d3", (("libz", "1.0.0"),), day=0)
        self.ok(self.accept(dep="d1", until=9, day=2))
        # one slot is enough for the one exposure that is not accepted
        self.assertEqual(self.upgrades(3, slots=1), [{"deployment_id": "d3", "ecosystem": "plain", "package": "libz", "version": "1.2.0"}])


class Persistence(unittest.TestCase):
    def build(self, srv):
        srv.reset()
        for v in ("1.0.0", "1.2.0"):
            srv.post("/releases", FEED, {"package": "libz", "version": v, "day": 0})
        srv.post("/advisories", FEED, {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None, "fixed": "1.2.0"}],
                                       "severity": 95, "likelihood": 10, "day": 0})
        srv.post("/deployments/d1/scans", SCANNER, {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]})
        first = srv.request("POST", "/acceptances", OPS, {"deployment_id": "d1", "advisory_id": "A1", "until": 10, "day": 3}, key="acc1")
        assert first[0] == 201, first
        srv.post("/releases", FEED, {"package": "tick", "version": "1.0.0", "day": 11})
        return first

    def reads(self, srv):
        out = []
        for d in (None, 2, 3, 10, 11):
            q = "" if d is None else "&as_of=%d" % d
            out.append(srv.get("/exposures?limit=500" + q, OPS))
            out.append(srv.get("/summary" + q.replace("&", "?"), OPS))
        return out

    def test_K4_acceptances_survive_kill_9(self):
        d = tempfile.mkdtemp(prefix="exposure-acc-")
        self.addCleanup(shutil.rmtree, d, True)
        srv = Server(d).start()
        self.addCleanup(srv.kill)
        first = self.build(srv)
        before = self.reads(srv)
        srv.kill()
        srv = Server(d).start()
        self.addCleanup(srv.kill)
        self.assertEqual(self.reads(srv), before)
        self.assertEqual(srv.request("POST", "/acceptances", OPS, {"deployment_id": "d1", "advisory_id": "A1", "until": 10, "day": 3},
                                     key="acc1"), first)
        self.assertEqual(before[0][1]["exposures"][0]["accepted_until"], None)  # live view at day 11
        self.assertEqual(before[4][1]["exposures"][0]["accepted_until"], 10)    # as_of 3

    def test_K4_acceptances_survive_export_and_import(self):
        a = Server().start()
        self.addCleanup(a.stop)
        first = self.build(a)
        before = self.reads(a)
        st, doc = a.request("GET", "/_test/export", timeout=10)
        self.assertEqual(st, 200)
        b = Server().start()
        self.addCleanup(b.stop)
        self.assertEqual(b.request("POST", "/_test/import", body=doc, timeout=10)[0], 204)
        self.assertEqual(self.reads(b), before)
        self.assertEqual(b.request("POST", "/acceptances", OPS, {"deployment_id": "d1", "advisory_id": "A1", "until": 10, "day": 3},
                                   key="acc1"), first)
        st, body = b.post("/acceptances", OPS, {"deployment_id": "d1", "advisory_id": "A1", "until": 30, "day": 12})
        self.assertEqual(st, 201, body)
        self.assertEqual(b.get("/exposures?limit=500", OPS)[1]["exposures"][0]["accepted_until"], 30)


if __name__ == "__main__":
    unittest.main()
