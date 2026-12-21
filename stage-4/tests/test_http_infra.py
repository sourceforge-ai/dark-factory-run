"""W1 black-box tests: runtime contract, auth, validation order, tokens, idempotency,
state transfer, persistence, concurrency. Test names carry the ledger R-IDs."""
import copy
import json
import shutil
import tempfile
import threading
import time
import unittest

from tests.helpers import (FEED, OPS, SCANNER, T1, T2, WORLD, Server, ServerCase)

ADV_BODY = {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None, "fixed": None}],
            "severity": 1, "likelihood": 1, "day": 0}


class Health(ServerCase):
    def test_R10_health_ok_without_auth(self):
        st, _ = self.srv.request("GET", "/health")
        self.assertEqual(st, 200)

    def test_R10_error_shape_and_content(self):
        st, body = self.srv.request("GET", "/deployments/d1")
        self.assertEqual(st, 401)
        self.assertEqual(set(body), {"error"})
        self.assertEqual(set(body["error"]), {"code", "message"})
        self.assertEqual(body["error"]["code"], "unauthenticated")


class Reset(ServerCase):
    def bad(self, world):
        self.assertErr(self.srv.request("POST", "/_test/reset", body=world), 422, "validation_failed")

    def mut(self, fn):
        w = copy.deepcopy(WORLD)
        fn(w)
        return w

    def test_R13_reset_204_needs_no_auth(self):
        st, _ = self.srv.request("POST", "/_test/reset", body=WORLD)
        self.assertEqual(st, 204)

    def test_R13_invalid_shapes_422(self):
        cases = [
            lambda w: w.pop("teams"), lambda w: w.pop("deployments"), lambda w: w.pop("feed_token"),
            lambda w: w.pop("scanner_token"), lambda w: w.pop("ops_token"),
            lambda w: w.update(extra=1),
            lambda w: w["teams"][0].update(extra=1),
            lambda w: w["deployments"][0].update(extra=1),
            lambda w: w["teams"].append({"team_id": "t1", "token": "other"}),   # dup team id
            lambda w: w["teams"].append({"team_id": "t3", "token": T1}),        # dup token
            lambda w: w.update(feed_token=T1),                                   # token reuse across roles
            lambda w: w.update(scanner_token=OPS),
            lambda w: w.update(feed_token=""), lambda w: w.update(ops_token=""),
            lambda w: w.update(scanner_token=5),
            lambda w: w["teams"][0].update(token=""), lambda w: w["teams"][0].update(team_id=""),
            lambda w: w["deployments"][0].update(criticality=0),
            lambda w: w["deployments"][0].update(criticality=6),
            lambda w: w["deployments"][0].update(criticality="3"),
            lambda w: w["deployments"][0].update(criticality=True),
            lambda w: w["deployments"][0].update(criticality=2.5),
            lambda w: w["deployments"][0].update(windows=[]),
            lambda w: w["deployments"][0].update(windows=[7]),
            lambda w: w["deployments"][0].update(windows=[-1]),
            lambda w: w["deployments"][0].update(windows=[1, 1]),
            lambda w: w["deployments"][0].update(windows=["1"]),
            lambda w: w["deployments"][0].update(windows=3),
            lambda w: w["deployments"][0].update(team_id="nope"),
            lambda w: w["deployments"].append(dict(w["deployments"][0])),       # dup deployment id
            lambda w: w["deployments"][0].pop("windows"),
            lambda w: w["deployments"][0].update(deployment_id=""),
            lambda w: w.update(teams={}),
            lambda w: w.update(deployments="x"),
        ]
        for i, fn in enumerate(cases):
            with self.subTest(case=i):
                self.bad(self.mut(fn))

    def test_R13_non_object_and_malformed_422(self):
        for raw in (b"[]", b"null", b"{", b"", b"\"x\"", b"1"):
            with self.subTest(raw=raw):
                self.assertErr(self.srv.request("POST", "/_test/reset", raw=raw), 422, "validation_failed")

    def test_R13_invalid_reset_changes_nothing(self):
        other = self.mut(lambda w: w.update(ops_token="ops-new"))
        other["deployments"][0]["criticality"] = 0
        self.bad(other)
        self.assertEqual(self.get("/deployments/d1", OPS)[0], 200)
        self.assertEqual(self.get("/deployments/d1", "ops-new")[0], 401)

    def test_R13_reset_replaces_everything(self):
        self.seed()
        self.assertEqual(self.post("/tokens", OPS, {"role": "feed", "token": "f2", "day": 5})[0], 200)
        w = self.mut(lambda w: w.update(feed_token="feed-b"))
        self.srv.reset(w)
        dep = self.get("/deployments/d1", OPS)[1]["deployment"]
        self.assertEqual(dep["packages"], [])
        self.assertIsNone(dep["last_scan_day"])
        self.assertEqual(self.get("/summary", OPS)[1]["day"], 0)
        self.assertEqual(self.post("/releases", "f2", {"package": "libz", "version": "1.0.0", "day": 0})[0], 401)
        # releases are gone: same release publishes again; day counter is back to 0
        self.assertEqual(self.post("/releases", "feed-b", {"package": "libz", "version": "1.0.0", "day": 0})[0], 201)
        self.assertEqual(self.post("/advisories/A1/exploited", "feed-b", {"day": 0})[0], 404)

    def test_R13_reset_with_no_deployments_or_teams(self):
        w = {"teams": [], "deployments": [], "feed_token": "a", "scanner_token": "b", "ops_token": "c"}
        self.srv.reset(w)
        self.assertEqual(self.get("/deployments/d1", "c")[0], 404)

    def test_R13_reset_clears_idempotency_records(self):
        self.assertEqual(self.release(key="same")[0], 201)
        self.srv.reset()
        self.assertEqual(self.release(key="same")[0], 201)
        self.assertEqual(self.release(key="same")[0], 201)  # replay
        self.assertEqual(self.release(version="2.0.0", key="same")[0], 409)


class Auth(ServerCase):
    ENDPOINTS = [
        ("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 0}),
        ("POST", "/advisories", ADV_BODY),
        ("POST", "/advisories/A1/exploited", {"day": 0}),
        ("POST", "/deployments/d1/scans", {"day": 0, "packages": []}),
        ("GET", "/deployments/d1", None),
        ("POST", "/deployments/d1/changes", {"day": 0, "criticality": 2}),
        ("POST", "/tokens", {"role": "feed", "token": "zz", "day": 0}),
        ("POST", "/plans", {"day": 0, "slots": 1}),
        ("GET", "/exposures", None),
        ("GET", "/summary", None),
        ("GET", "/advisories/A1", None),
    ]

    def test_R14_missing_or_unknown_token_401(self):
        for m, p, b in self.ENDPOINTS:
            for tok in (None, "bogus", ""):
                with self.subTest(path=p, token=tok):
                    self.assertErr(self.srv.request(m, p, tok, b, key="k1"), 401, "unauthenticated")

    def test_R14_non_bearer_scheme_401(self):
        st, _ = self.srv.request("GET", "/summary", headers={"Authorization": "Basic " + OPS})
        self.assertEqual(st, 401)
        st, _ = self.srv.request("GET", "/summary", headers={"Authorization": OPS})
        self.assertEqual(st, 401)

    def test_R14_wrong_role_403(self):
        toks = {"feed": FEED, "scanner": SCANNER, "ops": OPS, "team": T1}
        allowed = {
            ("POST", "/releases"): {"feed"}, ("POST", "/advisories"): {"feed"},
            ("POST", "/advisories/A1/exploited"): {"feed"},
            ("POST", "/deployments/d1/scans"): {"scanner"},
            ("GET", "/deployments/d1"): {"team", "ops"},
            ("POST", "/deployments/d1/changes"): {"ops"}, ("POST", "/tokens"): {"ops"},
            ("POST", "/plans"): {"ops"}, ("GET", "/exposures"): {"team", "ops"},
            ("GET", "/summary"): {"ops"}, ("GET", "/advisories/A1"): {"ops"},
        }
        for m, p, b in self.ENDPOINTS:
            for role, tok in toks.items():
                if role in allowed[(m, p)]:
                    continue
                with self.subTest(path=p, role=role):
                    # body invalid and ids unknown on purpose: 403 comes first
                    self.assertErr(self.srv.request(m, p.replace("d1", "nope").replace("A1", "nope"),
                                                    tok, {"zzz": 1} if b else None, key="k1"),
                                   403, "forbidden")

    def test_R12_401_before_422_and_404_before_422(self):
        self.assertErr(self.srv.request("POST", "/releases", "bogus", {"x": 1}), 401, "unauthenticated")
        self.assertErr(self.srv.request("POST", "/deployments/nope/changes", OPS, {"junk": 1}, key="k"), 404, "not_found")
        self.assertErr(self.srv.request("POST", "/deployments/nope/scans", SCANNER, {"junk": 1}, key="k"), 404, "not_found")
        self.assertErr(self.srv.request("POST", "/advisories/nope/exploited", FEED, {"junk": 1}, key="k"), 404, "not_found")

    def test_R14_team_sees_other_team_as_404(self):
        self.assertEqual(self.get("/deployments/d1", T1)[0], 200)
        self.assertErr(self.get("/deployments/d3", T1), 404, "not_found")
        self.assertErr(self.get("/deployments/nope", T1), 404, "not_found")
        self.assertEqual(self.get("/deployments/d3", OPS)[0], 200)
        self.assertEqual(self.get("/deployments/d3", T2)[0], 200)


class Validation(ServerCase):
    def test_R11_unknown_field_top_level_and_nested_422(self):
        self.assertErr(self.post("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0, "x": 1}), 422, "validation_failed")
        self.assertErr(self.advisory(ranges=[{"introduced": None, "fixed": None, "x": 1}]), 422, "validation_failed")
        self.assertErr(self.post("/deployments/d1/scans", SCANNER, {"day": 0, "packages": [{"package": "libz", "version": "1.0.0", "x": 1}]}), 422, "validation_failed")
        self.assertErr(self.post("/deployments/d1/scans", SCANNER, {"day": 0, "packages": [], "x": 1}), 422, "validation_failed")
        self.assertErr(self.post("/plans", OPS, {"day": 0, "slots": 1, "x": 1}), 422, "validation_failed")
        self.assertErr(self.post("/deployments/d1/changes", OPS, {"day": 0, "criticality": 2, "x": 1}), 422, "validation_failed")

    def test_R11_malformed_body_422(self):
        for raw in (b"{", b"", b"[]", b"null", b"\"s\"", b"{\"day\": 1,"):
            with self.subTest(raw=raw):
                self.assertErr(self.srv.request("POST", "/plans", OPS, raw=raw, key="kk"), 422, "validation_failed")

    def test_R6_day_type_range(self):
        for d in (-1, "1", 1.5, None, True, [1]):
            with self.subTest(day=d):
                self.assertErr(self.post("/plans", OPS, {"day": d, "slots": 1}), 422, "validation_failed")
        self.assertErr(self.post("/plans", OPS, {"slots": 1}), 422, "validation_failed")
        self.assertErr(self.post("/plans", OPS, {"day": 0}), 422, "validation_failed")

    def test_R7_bad_versions_422(self):
        bad = ["1.2", "1.2.3.4", "01.2.3", "1.02.3", "1.2.03", "1.2.-3", "a.b.c", "1.2.3 ", " 1.2.3", "v1.2.3",
               "1.2.1000000000", "1000000000.0.0", "", "1..3", "1.2.3-rc1", "+1.2.3", 123, None, ["1.2.3"], "1.2.3\n"]
        for v in bad:
            with self.subTest(version=v):
                self.assertErr(self.post("/releases", FEED, {"package": "libz", "version": v, "day": 0}), 422, "validation_failed")
        for v in ("0.0.0", "999999999.999999999.999999999", "1.10.0", "10.0.0"):
            with self.subTest(good=v):
                self.assertEqual(self.release(version=v)[0], 201)

    def test_R8_package_and_id_names(self):
        for n in ["a", "0", "a-b", "a" * 64, "0abc"]:
            with self.subTest(good=n):
                self.assertEqual(self.release(package=n)[0], 201)
        for n in ["", "-a", "A", "a_b", "a.b", "a" * 65, "a b", "\u00e9", "a/b", "a\n", "ab\n", 5, None]:
            with self.subTest(bad=n):
                self.assertErr(self.release(package=n), 422, "validation_failed")
        for i in ["A", "a" * 64, "A_b.c:d-e", "1"]:
            with self.subTest(good_id=i):
                self.assertEqual(self.advisory(aid=i)[0], 201)
        for i in ["", "a" * 65, "a b", "a/b", "\u00e9", "a@b", "A1\n", "\n", 7]:
            with self.subTest(bad_id=i):
                self.assertErr(self.advisory(aid=i), 422, "validation_failed")


class Days(ServerCase):
    def test_R6_stale_time_refused_and_changes_nothing(self):
        self.assertEqual(self.release(day=10)[0], 201)
        self.assertErr(self.release(version="1.1.0", day=9), 409, "stale_time")
        self.assertEqual(self.release(version="1.1.0", day=10)[0], 201)  # equal day ok; 1.1.0 was not stored
        self.assertEqual(self.get("/summary", OPS)[1]["day"], 10)

    def test_R6_refusals_do_not_raise_highest_day(self):
        self.assertEqual(self.release(day=3)[0], 201)
        self.assertErr(self.release(day=50), 409, "already_released")
        self.assertErr(self.post("/releases", FEED, {"package": "libz", "version": "x", "day": 60}), 422, "validation_failed")
        self.assertErr(self.post("/deployments/nope/scans", SCANNER, {"day": 70, "packages": []}), 404, "not_found")
        self.assertEqual(self.get("/summary", OPS)[1]["day"], 3)
        self.assertEqual(self.release(version="1.1.0", day=4)[0], 201)

    def test_R6_422_beats_stale_and_stale_beats_state_error(self):
        self.assertEqual(self.release(day=10)[0], 201)
        self.assertErr(self.post("/releases", FEED, {"package": "libz", "version": "bad", "day": 5}), 422, "validation_failed")
        self.assertErr(self.release(day=5), 409, "stale_time")          # duplicate would be already_released
        self.assertErr(self.post("/deployments/d1/scans", SCANNER, {"day": 5, "packages": [{"package": "zz", "version": "1.0.0"}]}), 409, "unknown_release")   # stage 4: late scan accepted as to time

    def test_R6_day_is_shared_across_endpoints(self):
        self.assertEqual(self.plan(day=14, slots=0)[0], 201)
        self.assertEqual(self.scan(day=13, packages=())[0], 200)      # stage 4: a scan may be up to 14 days late
        self.assertErr(self.post("/deployments/d1/changes", OPS, {"day": 2, "criticality": 5}), 409, "stale_time")
        self.assertErr(self.post("/tokens", OPS, {"role": "feed", "token": "zz", "day": 0}), 409, "stale_time")
        self.assertEqual(self.get("/deployments/d1", OPS)[1]["deployment"]["criticality"], 3)

    def test_R6_summary_day_is_highest_accepted(self):
        self.assertEqual(self.get("/summary", OPS)[1]["day"], 0)
        self.assertEqual(self.release(day=41)[0], 201)
        self.assertEqual(self.get("/summary", OPS)[1]["day"], 41)

    def test_R6_large_day_ok(self):
        self.assertEqual(self.release(day=10 ** 12)[0], 201)


class Tokens(ServerCase):
    def tok(self, body, key=None):
        return self.post("/tokens", OPS, body, key)

    def test_R15_team_token_replaced(self):
        st, body = self.tok({"team_id": "t1", "token": "new-t1", "day": 12})
        self.assertEqual((st, body), (200, {"token": {"team_id": "t1", "day": 12}}))
        self.assertEqual(self.get("/deployments/d1", T1)[0], 401)
        self.assertEqual(self.get("/deployments/d1", "new-t1")[0], 200)
        self.assertErr(self.get("/deployments/d3", "new-t1"), 404, "not_found")  # still team t1

    def test_R15_feed_and_scanner_replaced(self):
        st, body = self.tok({"role": "feed", "token": "feed-2", "day": 3})
        self.assertEqual((st, body), (200, {"token": {"role": "feed", "day": 3}}))
        self.assertEqual(self.release()[0], 401)
        self.assertEqual(self.post("/releases", "feed-2", {"package": "libz", "version": "1.0.0", "day": 3})[0], 201)
        st, body = self.tok({"role": "scanner", "token": "scan-2", "day": 3})
        self.assertEqual((st, body), (200, {"token": {"role": "scanner", "day": 3}}))
        self.assertEqual(self.scan(day=3, packages=())[0], 401)
        self.assertEqual(self.post("/deployments/d1/scans", "scan-2", {"day": 3, "packages": []})[0], 200)

    def test_R15_token_never_echoed(self):
        _, body = self.tok({"team_id": "t2", "token": "secret-xyz", "day": 0})
        self.assertNotIn("secret-xyz", json.dumps(body))

    def test_R15_token_taken_now_or_ever(self):
        for t in (T1, T2, FEED, SCANNER, OPS):
            with self.subTest(held=t):
                self.assertErr(self.tok({"team_id": "t2", "token": t, "day": 0}), 409, "token_taken")
                self.assertErr(self.tok({"role": "feed", "token": t, "day": 0}), 409, "token_taken")
        self.assertEqual(self.tok({"team_id": "t1", "token": "n1", "day": 0})[0], 200)
        self.assertErr(self.tok({"team_id": "t1", "token": T1, "day": 0}), 409, "token_taken")   # held before
        self.assertErr(self.tok({"team_id": "t2", "token": "n1", "day": 0}), 409, "token_taken")
        self.assertErr(self.tok({"team_id": "t1", "token": "n1", "day": 0}), 409, "token_taken")  # own current token
        self.assertEqual(self.tok({"team_id": "t1", "token": "n2", "day": 0})[0], 200)
        self.assertErr(self.tok({"role": "scanner", "token": "n1", "day": 0}), 409, "token_taken")  # n1 was held

    def test_R15_invalid_bodies_422(self):
        bad = [
            {"token": "x", "day": 0}, {"role": "feed", "team_id": "t1", "token": "x", "day": 0},
            {"role": "ops", "token": "x", "day": 0}, {"role": "team", "token": "x", "day": 0},
            {"role": "feed", "token": "x", "day": 0, "extra": 1}, {"team_id": "t1", "day": 0},
            {"team_id": "t1", "token": "", "day": 0}, {"team_id": "t1", "token": 5, "day": 0},
            {"team_id": "t1", "token": "x"}, {"team_id": 1, "token": "x", "day": 0},
            {"role": "feed", "scanner": True, "token": "x", "day": 0},
            {"role": "feed", "token": "x", "day": -1},
        ]
        for i, b in enumerate(bad):
            with self.subTest(i=i, body=b):
                self.assertErr(self.tok(b), 422, "validation_failed")

    def test_R15_unknown_team_404(self):
        self.assertErr(self.tok({"team_id": "nope", "token": "x", "day": 0}), 404, "not_found")

    def test_R15_stale_before_token_taken(self):
        self.assertEqual(self.release(day=9)[0], 201)
        self.assertErr(self.tok({"team_id": "t1", "token": T2, "day": 1}), 409, "stale_time")

    def test_R15_failed_token_change_changes_nothing(self):
        self.assertErr(self.tok({"team_id": "t1", "token": FEED, "day": 0}), 409, "token_taken")
        self.assertEqual(self.get("/deployments/d1", T1)[0], 200)

    def test_R27_keys_survive_token_change(self):
        self.assertEqual(self.release(key="K")[0], 201)
        self.tok({"role": "feed", "token": "feed-2", "day": 0})
        st, body = self.srv.request("POST", "/releases", "feed-2",
                                    {"package": "libz", "version": "1.0.0", "day": 0}, key="K")
        self.assertEqual((st, body["release"]["version"]), (201, "1.0.0"))   # scope = caller, not token
        self.assertErr(self.srv.request("POST", "/releases", "feed-2", {"package": "libz", "version": "9.0.0", "day": 0}, key="K"),
                       409, "idempotency_key_reuse")


class Idempotency(ServerCase):
    def test_R27_key_required_on_each_endpoint(self):
        self.seed()
        reqs = [
            ("/releases", FEED, {"package": "libq", "version": "1.0.0", "day": 0}),
            ("/advisories", FEED, dict(ADV_BODY, advisory_id="A9")),
            ("/advisories/A1/exploited", FEED, {"day": 0}),
            ("/deployments/d1/scans", SCANNER, {"day": 0, "packages": []}),
            ("/deployments/d1/changes", OPS, {"day": 0, "criticality": 2}),
            ("/tokens", OPS, {"role": "feed", "token": "zz", "day": 0}),
            ("/plans", OPS, {"day": 0, "slots": 1}),
        ]
        for path, tok, body in reqs:
            with self.subTest(path=path):
                self.assertErr(self.srv.request("POST", path, tok, body), 422, "validation_failed")
        for path, tok, body in reqs:    # nothing was applied by the keyless calls
            with self.subTest(applied=path):
                self.assertIn(self.post(path, tok, body)[0], (200, 201))

    def test_R27_key_length_and_charset(self):
        body = {"package": "libz", "version": "1.0.0", "day": 0}
        for k in ("", "a" * 201, "tab\t", "\u00e9", "\x7f"):
            with self.subTest(key=k):
                self.assertErr(self.srv.request("POST", "/releases", FEED, body, key=k), 422, "validation_failed")
        self.assertEqual(self.srv.request("POST", "/releases", FEED, body, key="a" * 200)[0], 201)
        self.assertEqual(self.srv.request("POST", "/releases", FEED, dict(body, version="1.1.0"), key="!")[0], 201)
        self.assertEqual(self.srv.request("POST", "/releases", FEED, dict(body, version="1.2.0"), key="~~~~")[0], 201)
        self.assertEqual(self.srv.request("POST", "/releases", FEED, dict(body, version="1.3.0"), key="has space")[0], 201)
        self.assertEqual(self.srv.request("POST", "/releases", FEED, dict(body, version="1.4.0"), key=" a b ")[0], 201)

    def test_R27_refusals_before_key_check_do_not_consume_key(self):
        good = {"package": "libz", "version": "1.0.0", "day": 0}
        self.assertErr(self.srv.request("POST", "/releases", FEED, dict(good, version="bad"), key="U"), 422, "validation_failed")
        self.assertErr(self.srv.request("POST", "/releases", "bogus", good, key="U"), 401, "unauthenticated")
        self.assertErr(self.srv.request("POST", "/releases", OPS, good, key="U"), 403, "forbidden")
        self.assertErr(self.srv.request("POST", "/deployments/nope/scans", SCANNER, {"day": 0, "packages": []}, key="U"), 404, "not_found")
        self.assertErr(self.srv.request("POST", "/releases", FEED, dict(good, x=1), key="U"), 422, "validation_failed")
        self.assertEqual(self.srv.request("POST", "/releases", FEED, good, key="U")[0], 201)    # key still free
        self.assertEqual(self.srv.request("POST", "/releases", FEED, good, key="U")[0], 201)    # now a replay
        # an invalid Idempotency-Key is also not stored
        self.assertErr(self.srv.request("POST", "/releases", FEED, dict(good, version="2.0.0"), key=""), 422, "validation_failed")
        self.assertEqual(self.release(version="2.0.0")[0], 201)

    def test_R27_path_404_is_not_stored_and_does_not_consume_key(self):
        self.assertErr(self.srv.request("POST", "/advisories/NOPE/exploited", FEED, {"day": 0}, key="S1"), 404, "not_found")
        self.advisory(aid="NOPE")
        st, body = self.srv.request("POST", "/advisories/NOPE/exploited", FEED, {"day": 0}, key="S1")
        self.assertEqual((st, body["advisory"]["exploited_day"]), (200, 0))

    def test_R27_replay_returns_first_response_and_changes_nothing(self):
        first = self.release(key="K1")
        self.assertEqual(first[0], 201)
        self.assertEqual(self.release(key="K1"), first)
        self.assertErr(self.release(), 409, "already_released")

    def test_R27_refusal_replayed_too(self):
        self.release()
        first = self.release(key="K2")
        self.assertErr(first, 409, "already_released")
        self.assertEqual(self.release(key="K2"), first)

    def test_R27_refusal_replay_not_overwritten_by_state_change(self):
        first = self.scan(packages=(("libz", "1.0.0"),), key="K3")
        self.assertErr(first, 409, "unknown_release")
        self.release()
        self.assertEqual(self.scan(packages=(("libz", "1.0.0"),), key="K3"), first)
        self.assertEqual(self.scan(packages=(("libz", "1.0.0"),))[0], 200)

    def test_R27_key_reuse_different_body_or_path_409(self):
        self.assertEqual(self.release(key="K4")[0], 201)
        self.assertErr(self.release(version="1.1.0", key="K4"), 409, "idempotency_key_reuse")
        self.assertErr(self.post("/advisories", FEED, ADV_BODY, key="K4"), 409, "idempotency_key_reuse")
        self.release()
        self.assertErr(self.release(key="K5"), 409, "already_released")
        self.assertErr(self.release(version="3.0.0", key="K5"), 409, "idempotency_key_reuse")

    def test_R27_replay_and_reuse_checked_before_stale(self):
        self.assertEqual(self.release(day=5, key="K6")[0], 201)
        self.assertEqual(self.release(version="9.9.9", day=20)[0], 201)
        st, body = self.release(day=5, key="K6")      # day 5 < 20 but it is a repeat
        self.assertEqual((st, body["release"]["day"]), (201, 5))
        self.assertErr(self.release(version="7.0.0", day=5, key="K6"), 409, "idempotency_key_reuse")

    def test_R27_invalid_body_with_reused_key_is_422(self):
        self.assertEqual(self.release(key="K7")[0], 201)
        self.assertErr(self.post("/releases", FEED, {"package": "libz", "version": "bad", "day": 0}, key="K7"), 422, "validation_failed")

    def test_R27_auth_checked_before_key_replay(self):
        self.assertEqual(self.release(key="K8")[0], 201)
        body = {"package": "libz", "version": "1.0.0", "day": 0}
        self.assertErr(self.srv.request("POST", "/releases", "bogus", body, key="K8"), 401, "unauthenticated")
        self.assertErr(self.srv.request("POST", "/releases", OPS, body, key="K8"), 403, "forbidden")

    def test_R27_stale_time_refusal_is_stored(self):
        self.assertEqual(self.release(day=10)[0], 201)
        first = self.release(version="2.0.0", day=5, key="ST")
        self.assertErr(first, 409, "stale_time")
        self.assertEqual(self.release(version="2.0.0", day=5, key="ST"), first)
        self.assertErr(self.release(version="3.0.0", day=11, key="ST"), 409, "idempotency_key_reuse")
        self.assertEqual(self.release(version="3.0.0", day=11)[0], 201)     # nothing was applied meanwhile

    def test_R27_token_refusals_replay(self):
        nope = {"team_id": "nope", "token": "zz", "day": 0}
        first = self.post("/tokens", OPS, nope, key="TK1")
        self.assertErr(first, 404, "not_found")
        self.assertEqual(self.post("/tokens", OPS, nope, key="TK1"), first)
        self.assertErr(self.post("/tokens", OPS, dict(nope, token="zy"), key="TK1"), 409, "idempotency_key_reuse")
        taken = {"team_id": "t1", "token": FEED, "day": 0}
        first = self.post("/tokens", OPS, taken, key="TK2")
        self.assertErr(first, 409, "token_taken")
        self.assertEqual(self.post("/tokens", OPS, taken, key="TK2"), first)
        self.assertErr(self.post("/tokens", OPS, dict(taken, day=1), key="TK2"), 409, "idempotency_key_reuse")

    def test_R27_token_success_replay_does_not_rotate_again(self):
        body = {"team_id": "t1", "token": "n-tok", "day": 0}
        first = self.post("/tokens", OPS, body, key="TK3")
        self.assertEqual(first[0], 200)
        self.assertEqual(self.post("/tokens", OPS, body, key="TK3"), first)     # not token_taken
        self.assertEqual(self.get("/deployments/d1", "n-tok")[0], 200)

    def test_R27_keys_scoped_per_caller(self):
        self.assertEqual(self.release(key="same")[0], 201)
        st, body = self.post("/plans", OPS, {"day": 0, "slots": 1}, key="same")      # other caller: no replay/reuse
        self.assertEqual((st, list(body)), (201, ["plan"]))
        st, _ = self.srv.request("POST", "/deployments/d1/scans", SCANNER, {"day": 0, "packages": []}, key="same")
        self.assertEqual(st, 200)

    def test_R27_plan_replay_and_new_key_already_planned(self):
        first = self.plan(day=2, slots=3, key="P")
        self.assertEqual(first[0], 201)
        self.assertEqual(self.plan(day=2, slots=3, key="P"), first)
        self.assertErr(self.plan(day=2, slots=3, key="P2"), 409, "already_planned")
        self.assertErr(self.plan(day=2, slots=4, key="P"), 409, "idempotency_key_reuse")

    def test_R27_exploited_replay(self):
        self.advisory()
        first = self.post("/advisories/A1/exploited", FEED, {"day": 4}, key="E")
        self.assertEqual(first[0], 200)
        self.assertEqual(self.post("/advisories/A1/exploited", FEED, {"day": 4}, key="E"), first)
        self.assertErr(self.post("/advisories/A1/exploited", FEED, {"day": 4}), 409, "already_exploited")
        self.assertErr(self.post("/advisories/A1/exploited", FEED, {"day": 5}, key="E"), 409, "idempotency_key_reuse")

    def test_R27_same_key_other_path_param_is_reuse(self):
        self.advisory()
        self.advisory(aid="A2")
        self.assertEqual(self.post("/advisories/A1/exploited", FEED, {"day": 1}, key="E1")[0], 200)
        self.assertErr(self.post("/advisories/A2/exploited", FEED, {"day": 1}, key="E1"), 409, "idempotency_key_reuse")


class Transfer(ServerCase):
    def build(self):
        self.seed()
        self.post("/tokens", OPS, {"role": "scanner", "token": "scan-2", "day": 1})
        self.post("/deployments/d1/changes", OPS, {"day": 2, "criticality": 5})
        self.assertEqual(self.plan(day=3, slots=2, key="PK")[0], 201)

    def snapshot(self):
        g = self.srv.get
        return {"d1": g("/deployments/d1", OPS), "exp": g("/exposures", OPS),
                "sum": g("/summary", OPS), "adv": g("/advisories/A1", OPS)}

    def test_R28_export_is_json_and_roundtrips(self):
        self.build()
        before = self.snapshot()
        st, doc = self.srv.request("GET", "/_test/export", timeout=10)
        self.assertEqual(st, 200)
        self.assertIsInstance(doc, (dict, list))
        self.srv.reset({"teams": [], "deployments": [], "feed_token": "a", "scanner_token": "b", "ops_token": "c"})
        self.assertEqual(self.get("/deployments/d1", OPS)[0], 401)
        self.assertEqual(self.srv.request("POST", "/_test/import", body=doc, timeout=10)[0], 204)
        self.assertEqual(self.snapshot(), before)

    def test_R28_import_restores_tokens_days_and_idempotency(self):
        self.build()
        _, doc = self.srv.request("GET", "/_test/export", timeout=10)
        first_plan = self.plan(day=3, slots=2, key="PK")
        self.srv.reset()
        self.assertEqual(self.srv.request("POST", "/_test/import", body=doc, timeout=10)[0], 204)
        self.assertEqual(self.get("/deployments/d1", OPS)[1]["deployment"]["criticality"], 5)
        self.assertEqual(self.scan(day=3, packages=())[0], 401)               # old scanner token replaced
        self.assertEqual(self.srv.request("POST", "/deployments/d1/scans", "scan-2", {"day": 3, "packages": []}, key="s")[0], 200)
        self.assertEqual(self.plan(day=3, slots=2, key="PK"), first_plan)     # replay survived
        self.assertErr(self.plan(day=3, slots=2, key="PK-new"), 409, "already_planned")
        self.assertErr(self.release(version="4.0.0", day=2), 409, "stale_time")   # highest day = 3
        self.assertErr(self.post("/tokens", OPS, {"role": "feed", "token": "scan-tok", "day": 3}), 409, "token_taken")

    def test_R28_import_replaces_current_state(self):
        _, doc = self.srv.request("GET", "/_test/export", timeout=10)
        self.release(version="5.0.0", day=8)
        self.assertEqual(self.srv.request("POST", "/_test/import", body=doc, timeout=10)[0], 204)
        self.assertEqual(self.get("/summary", OPS)[1]["day"], 0)
        self.assertEqual(self.release(version="5.0.0", day=0)[0], 201)

    def test_R28_foreign_documents_422_and_change_nothing(self):
        self.build()
        before = self.snapshot()
        _, doc = self.srv.request("GET", "/_test/export", timeout=10)
        foreign = [{}, [], {"a": 1}, "x", None, 5, WORLD, {"teams": [], "deployments": []},
                   {"format": "other", "data": []}]
        if isinstance(doc, dict) and doc:
            truncated = dict(doc)
            truncated.pop(next(iter(truncated)))
            foreign.append(truncated)
        for i, f in enumerate(foreign):
            with self.subTest(i=i):
                self.assertErr(self.srv.request("POST", "/_test/import", body=f, timeout=10), 422, "validation_failed")
        self.assertErr(self.srv.request("POST", "/_test/import", raw=b"{not json", timeout=10), 422, "validation_failed")
        self.assertEqual(self.snapshot(), before)


class Hardening(ServerCase):
    def test_R28_altered_exports_are_foreign_422_and_change_nothing(self):
        import random
        self.seed()
        self.post("/deployments/d1/changes", OPS, {"day": 1, "criticality": 5})
        st, doc = self.srv.request("GET", "/_test/export", timeout=10)
        self.assertEqual(st, 200)
        before = (self.get("/deployments/d1", OPS), self.get("/exposures", OPS), self.get("/summary", OPS))

        def paths(node, path=()):
            yield path
            if isinstance(node, dict):
                for k, v in node.items():
                    yield from paths(v, path + (k,))
            elif isinstance(node, list):
                for i, v in enumerate(node):
                    yield from paths(v, path + (i,))

        def at(root, path):
            for k in path:
                root = root[k]
            return root
        all_paths = [q for q in paths(doc) if q]
        removable = [q for q in all_paths if isinstance(at(doc, q[:-1]), dict)]
        numbers = [q for q in all_paths if isinstance(at(doc, q), int) and not isinstance(at(doc, q), bool)]
        strings = [q for q in all_paths if isinstance(at(doc, q), str)]
        self.assertTrue(removable and numbers and strings)
        rnd = random.Random(3)
        mutations = []
        team_paths = [q for q in removable if q[-1] == "team_id"]
        for q in team_paths[:2]:
            mutations.append(("drop team_id", q, "del"))
        for q in rnd.sample(removable, min(10, len(removable))):
            mutations.append(("drop key", q, "del"))
        for q in rnd.sample(numbers, min(8, len(numbers))):
            mutations.append(("bump number", q, "num"))
        for q in rnd.sample(strings, min(8, len(strings))):
            mutations.append(("alter string", q, "str"))
        for what, q, kind in mutations:
            m = json.loads(json.dumps(doc))
            parent = at(m, q[:-1])
            if kind == "del":
                del parent[q[-1]]
            elif kind == "num":
                parent[q[-1]] += 1
            else:
                parent[q[-1]] = parent[q[-1]] + "x"
            with self.subTest(what=what, path=q):
                self.assertErr(self.srv.request("POST", "/_test/import", body=m, timeout=10), 422, "validation_failed")
        self.assertEqual((self.get("/deployments/d1", OPS), self.get("/exposures", OPS), self.get("/summary", OPS)), before)

    def test_R11_deeply_nested_bodies_are_422_not_500(self):
        n = 5000
        for raw in (b"[" * n + b"]" * n, b'{"a":' * n + b"1" + b"}" * n, b"[" * n):
            with self.subTest(prefix=raw[:6], n=len(raw)):
                self.assertErr(self.srv.request("POST", "/releases", FEED, raw=raw, key="deep"), 422, "validation_failed")
                self.assertErr(self.srv.request("POST", "/_test/reset", raw=raw, timeout=10), 422, "validation_failed")
                self.assertErr(self.srv.request("POST", "/_test/import", raw=raw, timeout=10), 422, "validation_failed")
        self.assertEqual(self.get("/deployments/d1", OPS)[0], 200)        # still serving and state intact

    def test_R14_path_ids_are_percent_decoded(self):
        w = json.loads(json.dumps(WORLD))
        w["deployments"].append({"deployment_id": "a:b", "team_id": "t1", "criticality": 1, "windows": [0]})
        self.srv.reset(w)
        for path in ("/deployments/a:b", "/deployments/a%3Ab", "/deployments/a%3ab"):
            with self.subTest(path=path):
                st, body = self.get(path, OPS)
                self.assertEqual(st, 200, body)
                self.assertEqual(body["deployment"]["deployment_id"], "a:b")
                self.assertEqual(self.get(path, T1)[0], 200)
        self.assertEqual(self.advisory(aid="A:1")[0], 201)
        self.assertEqual(self.get("/advisories/A%3A1", OPS)[1]["advisory"]["advisory_id"], "A:1")
        self.assertEqual(self.post("/advisories/A%3A1/exploited", FEED, {"day": 1})[0], 200)
        self.assertEqual(self.get("/exposures?deployment_id=a%3Ab", OPS)[0], 200)
        self.assertErr(self.get("/deployments/a%2Fb", OPS), 404, "not_found")
        self.assertErr(self.get("/deployments/nope%3A", OPS), 404, "not_found")


class Persistence(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="exposure-persist-")
        self.srv = None
        self.addCleanup(shutil.rmtree, self.d, True)
        self.addCleanup(lambda: self.srv and self.srv.kill())

    def boot(self):
        self.srv = Server(self.d).start()
        return self.srv

    def code(self, r):
        return r[1]["error"]["code"]

    def test_R9_kill9_keeps_every_response_true(self):
        srv = self.boot()
        srv.reset()
        rel = {"package": "libz", "version": "1.0.0", "day": 2}
        adv = {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
               "severity": 75, "likelihood": 1, "day": 2}
        self.assertEqual(srv.post("/releases", FEED, rel, key="R1")[0], 201)
        self.assertEqual(srv.post("/releases", FEED, {"package": "libz", "version": "1.2.0", "day": 2})[0], 201)
        advr = srv.post("/advisories", FEED, adv, key="A1k")
        self.assertEqual(advr[0], 201)
        self.assertEqual(srv.post("/deployments/d1/scans", SCANNER, {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]})[0], 200)
        self.assertEqual(srv.post("/tokens", OPS, {"role": "feed", "token": "feed-new", "day": 3})[0], 200)
        self.assertEqual(srv.post("/deployments/d1/changes", OPS, {"day": 4, "criticality": 5})[0], 200)
        plan = srv.post("/plans", OPS, {"day": 4, "slots": 5}, key="PL")
        self.assertEqual(plan[0], 201)
        exposures = srv.get("/exposures", OPS)
        summary = srv.get("/summary", OPS)
        self.assertEqual(len(exposures[1]["exposures"]), 1)
        srv.kill()
        srv = self.boot()
        self.assertEqual(srv.get("/exposures", OPS), exposures)
        self.assertEqual(srv.get("/summary", OPS), summary)
        dep = srv.get("/deployments/d1", OPS)[1]["deployment"]
        self.assertEqual((dep["criticality"], dep["last_scan_day"]), (5, 3))
        self.assertEqual(srv.post("/releases", FEED, rel)[0], 401)                       # old feed token gone
        self.assertEqual(self.code(srv.post("/releases", "feed-new", dict(rel, day=4))), "already_released")
        self.assertEqual(self.code(srv.request("POST", "/releases", "feed-new", dict(rel, version="9.0.0"), key="R1")), "idempotency_key_reuse")
        self.assertEqual(srv.request("POST", "/plans", OPS, {"day": 4, "slots": 5}, key="PL"), plan)
        self.assertEqual(srv.request("POST", "/advisories", "feed-new", adv, key="A1k"), advr)
        self.assertEqual(self.code(srv.post("/plans", OPS, {"day": 4, "slots": 1})), "already_planned")
        self.assertEqual(self.code(srv.post("/releases", "feed-new", {"package": "libq", "version": "1.0.0", "day": 3})), "stale_time")
        self.assertEqual(srv.post("/releases", "feed-new", {"package": "libq", "version": "1.0.0", "day": 6})[0], 201)
        srv.kill()
        srv = self.boot()
        self.assertEqual(self.code(srv.post("/releases", "feed-new", {"package": "libq", "version": "1.0.0", "day": 6})), "already_released")

    def test_R9_refusal_replay_survives_restart(self):
        srv = self.boot()
        srv.reset()
        rel = {"package": "libz", "version": "1.0.0", "day": 0}
        srv.post("/releases", FEED, rel)
        first = srv.post("/releases", FEED, rel, key="X")
        self.assertEqual(first[0], 409)
        srv.kill()
        srv = self.boot()
        self.assertEqual(srv.request("POST", "/releases", FEED, rel, key="X"), first)
        self.assertEqual(self.code(srv.request("POST", "/releases", FEED, dict(rel, version="2.0.0"), key="X")), "idempotency_key_reuse")

    def test_R9_state_after_import_survives_restart(self):
        srv = self.boot()
        srv.reset()
        rel = {"package": "libz", "version": "1.0.0", "day": 7}
        srv.post("/releases", FEED, rel, key="I1")
        _, doc = srv.request("GET", "/_test/export", timeout=10)
        srv.reset()
        self.assertEqual(srv.request("POST", "/_test/import", body=doc, timeout=10)[0], 204)
        srv.kill()
        srv = self.boot()
        self.assertEqual(srv.get("/summary", OPS)[1]["day"], 7)
        self.assertEqual(srv.request("POST", "/releases", FEED, rel, key="I1")[0], 201)

    def test_R9_torn_last_journal_line_tolerated(self):
        import os
        junks = (b'{"op": "release", "package": "lib', b"\x00\xff garbage \xc3\x28", b"{}", b"[1,2")
        for n, junk in enumerate(junks):
            with self.subTest(junk=junk):
                shutil.rmtree(self.d, ignore_errors=True)
                os.makedirs(self.d)
                srv = self.boot()
                srv.reset()
                rel = {"package": "libz", "version": "1.0.0", "day": 4}
                first = srv.post("/releases", FEED, rel, key="TORN")
                self.assertEqual(first[0], 201)
                srv.kill()
                journal = os.path.join(self.d, "journal.log")
                self.assertTrue(os.path.isfile(journal) and os.path.getsize(journal) > 0, "journal.log missing (D7)")
                with open(journal, "ab") as fh:     # a crash mid-write leaves a partial last record
                    fh.write(junk)
                srv = self.boot()
                self.assertEqual(srv.get("/summary", OPS)[1]["day"], 4)
                self.assertEqual(srv.request("POST", "/releases", FEED, rel, key="TORN"), first)
                self.assertEqual(self.code(srv.post("/releases", FEED, rel)), "already_released")
                self.assertEqual(srv.post("/releases", FEED, {"package": "libq", "version": "1.0.0", "day": 5})[0], 201)
                srv.kill()
                srv = self.boot()                   # the junk tail did not corrupt later appends
                self.assertEqual(self.code(srv.post("/releases", FEED, {"package": "libq", "version": "1.0.0", "day": 5})), "already_released")
                self.assertEqual(srv.get("/summary", OPS)[1]["day"], 5)
                srv.kill()

    def test_R9_survives_restart_after_reset_only(self):
        srv = self.boot()
        srv.reset()
        srv.kill()
        srv = self.boot()
        self.assertEqual(srv.get("/deployments/d1", OPS)[0], 200)
        self.assertEqual(srv.get("/deployments/d1", T2)[0], 404)


class Concurrency(ServerCase):
    def run_parallel(self, fns):
        out = [None] * len(fns)

        def w(i):
            try:
                out[i] = fns[i]()
            except Exception as e:  # noqa
                out[i] = ("exc", repr(e))
        ts = [threading.Thread(target=w, args=(i,)) for i in range(len(fns))]
        t0 = time.time()
        for t in ts:
            t.start()
        for t in ts:
            t.join(20)
        return out, time.time() - t0

    def test_R9_50_concurrent_reads(self):
        self.seed()
        out, dt = self.run_parallel([lambda: self.get("/exposures", OPS)] * 50)
        self.assertTrue(all(o[0] == 200 for o in out), out[:3])
        self.assertLess(dt, 5)

    def test_R29_50_distinct_concurrent_releases_all_land(self):
        out, dt = self.run_parallel([(lambda i=i: self.release(package="p%d" % i)) for i in range(50)])
        self.assertEqual([o[0] for o in out], [201] * 50)
        self.assertLess(dt, 8)

    def test_R29_same_release_concurrently_one_201(self):
        out, _ = self.run_parallel([lambda: self.release()] * 50)
        self.assertEqual(sorted(o[0] for o in out), [201] + [409] * 49)

    def test_R29_same_key_concurrent_retries_one_effect(self):
        out, _ = self.run_parallel([lambda: self.release(key="RETRY")] * 50)
        self.assertEqual({json.dumps(o, sort_keys=True) for o in out}, {json.dumps(out[0], sort_keys=True)})
        self.assertEqual(out[0][0], 201)
        self.assertErr(self.release(), 409, "already_released")

    def test_R29_concurrent_plans_for_one_day_one_wins(self):
        out, _ = self.run_parallel([(lambda i=i: self.plan(day=1, slots=i)) for i in range(20)])
        self.assertEqual(sorted(o[0] for o in out), [201] + [409] * 19)

    def test_R29_concurrent_token_claims_one_wins(self):
        out, _ = self.run_parallel([(lambda i=i: self.post("/tokens", OPS, {"team_id": "t%d" % (1 + i % 2), "token": "same-new", "day": 0})) for i in range(20)])
        self.assertEqual(sorted(o[0] for o in out), [200] + [409] * 19)

    def test_R29_concurrent_day_race_never_lowers(self):
        out, _ = self.run_parallel([(lambda i=i: self.release(package="q%d" % i, day=i)) for i in range(50)])
        top = self.get("/summary", OPS)[1]["day"]
        ok = [i for i, o in enumerate(out) if o[0] == 201]
        self.assertEqual(top, max(ok))
        for o in out:
            self.assertIn(o[0], (201, 409))


if __name__ == "__main__":
    unittest.main()
