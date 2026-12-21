"""Stage 2 item F: GET /dashboard (S16). Part 1 is plain HTTP; part 2 drives a headless Chromium/Edge
through the DevTools protocol (tests/cdp.py) and is skipped only when no such browser is installed."""
import http.client
import json
import re
import unittest
from urllib.parse import urlparse

from tests import cdp
from tests.helpers import FEED, OPS, SCANNER, T1, ServerCase

TESTIDS = ["dashboard-token", "dashboard-open", "dashboard-refresh", "dashboard-error", "summary-day",
           "summary-open-exposures", "summary-overdue", "summary-exploited-open", "summary-risk",
           "exposures-ecosystem", "exposures"]
ECOSYSTEMS = ["", "plain", "wren", "heron", "crane"]


def fetch(srv, path, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
    c.request("GET", path, headers=headers or {})
    r = c.getresponse()
    return r.status, r.getheader("Content-Type") or "", r.read().decode("utf-8", "replace")


class DashboardHttp(ServerCase):
    def test_s16_served_without_token_as_html(self):
        st, ctype, html = fetch(self.srv, "/dashboard")
        self.assertEqual(st, 200)
        self.assertIn("text/html", ctype.lower())
        self.assertIn("<", html)

    def test_s16_also_served_with_a_bad_token_header(self):
        st, _, _ = fetch(self.srv, "/dashboard", {"Authorization": "Bearer nonsense"})
        self.assertEqual(st, 200)

    def test_s16_page_names_every_required_testid(self):
        _, _, html = fetch(self.srv, "/dashboard")
        for t in TESTIDS:
            with self.subTest(testid=t):
                self.assertIn(t, html)
        for t in ("exposure-", "-package", "-version", "-due", "-state"):
            with self.subTest(row_part=t):
                self.assertIn(t, html)

    def test_s16_ecosystem_options_present_in_page(self):
        _, _, html = fetch(self.srv, "/dashboard")
        for e in ECOSYSTEMS[1:]:
            with self.subTest(eco=e):
                self.assertIn(e, html)

    def test_s16_loads_nothing_from_other_hosts(self):
        _, _, html = fetch(self.srv, "/dashboard")
        for m in re.finditer(r"""(?:src|href|action|data)\s*=\s*["']?\s*((?:https?:)?//[^"'\s>]+)""", html, re.I):
            self.fail("external reference: " + m.group(1))
        for m in re.finditer(r"""url\(\s*["']?\s*((?:https?:)?//[^)"']+)""", html, re.I):
            self.fail("external css url: " + m.group(1))
        for m in re.finditer(r"""@import\s+["']?((?:https?:)?//[^"';\s]+)""", html, re.I):
            self.fail("external import: " + m.group(1))
        for m in re.finditer(r"""(?:fetch|open|import|importScripts|WebSocket|EventSource)\s*\(\s*["'`]((?:https?:|wss?:)?//[^"'`]+)""", html):
            self.fail("external call: " + m.group(1))

    def test_s16_page_needs_no_token_but_data_endpoints_still_do(self):
        self.assertEqual(self.get("/summary", None)[0], 401)
        self.assertEqual(self.get("/exposures", None)[0], 401)
        self.assertEqual(self.get("/summary", T1)[0], 403)

    def test_s16_dashboard_is_stable_across_requests(self):
        a = fetch(self.srv, "/dashboard")
        b = fetch(self.srv, "/dashboard")
        self.assertEqual((a[0], a[2]), (b[0], b[2]))

    def test_s16_dashboard_does_not_change_state(self):
        before = self.get("/summary", OPS)
        fetch(self.srv, "/dashboard")
        self.assertEqual(self.get("/summary", OPS), before)


@unittest.skipUnless(cdp.find_browser(), "no headless Chromium/Edge on this machine")
class DashboardBrowser(ServerCase):
    browser = None

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.browser_error = None
        if cls.srv is None:
            return
        try:
            cls.browser = cdp.Browser().start()
        except Exception as e:  # reported by each test
            cls.browser_error = e

    @classmethod
    def tearDownClass(cls):
        if cls.browser:
            cls.browser.stop()
        super().tearDownClass()

    def setUp(self):
        super().setUp()
        if self.browser_error:
            self.fail("browser did not start: %s" % self.browser_error)
        self.b = self.browser
        self.b.events.clear()

    # data ------------------------------------------------------------------------------------
    def rel(self, eco, package, version, day=0):
        body = {"package": package, "version": version, "day": day}
        if eco != "plain":
            body["ecosystem"] = eco
        self.assertEqual(self.post("/releases", FEED, body)[0], 201, (eco, package, version))

    def adv(self, aid, eco, package, lo, hi, severity, day=0):
        body = {"advisory_id": aid, "package": package, "ranges": [{"introduced": lo, "fixed": hi}],
                "severity": severity, "likelihood": 100, "day": day}
        if eco != "plain":
            body["ecosystem"] = eco
        self.assertEqual(self.post("/advisories", FEED, body)[0], 201, aid)

    def scan(self, dep, pkgs, day=0):
        ps = [dict({"package": p, "version": v}, **({} if e == "plain" else {"ecosystem": e})) for e, p, v in pkgs]
        self.assertEqual(self.post("/deployments/%s/scans" % dep, SCANNER, {"day": day, "packages": ps})[0], 200)

    def fleet(self):
        self.rel("plain", "libz", "1.0.0")
        self.rel("plain", "libz", "1.2.0")
        self.rel("heron", "libz", "1.9")
        self.rel("heron", "libz", "2.0")
        self.rel("wren", "libz", "1.0.0-rc.1")
        self.rel("wren", "libz", "1.0.0")
        self.rel("crane", "libz", "1.0-1")
        self.rel("crane", "libz", "1.1-1")
        self.rel("heron", "bulk", "1.0")
        self.adv("AP", "plain", "libz", "1.0.0", "1.2.0", 50)
        self.adv("AH", "heron", "libz", "1.0", "2.0", 95)
        self.adv("AW", "wren", "libz", None, "1.0.0", 30)
        self.adv("AC", "crane", "libz", "1.0-1", "1.1-1", 75)
        for i in range(60):
            self.adv("M%03d" % i, "heron", "bulk", None, None, 10 + i)
        self.scan("d1", [("plain", "libz", "1.0.0"), ("heron", "libz", "1.9"), ("wren", "libz", "1.0.0-rc.1"),
                         ("crane", "libz", "1.0-1"), ("heron", "bulk", "1.0")])
        self.scan("d2", [("heron", "libz", "1.9")])
        self.scan("d3", [("heron", "libz", "1.9"), ("crane", "libz", "1.0-1")])
        self.assertEqual(self.post("/advisories/AC/exploited", FEED, {"day": 1})[0], 200)
        self.assertEqual(self.post("/releases", FEED, {"package": "bump", "version": "1.0.0", "day": 20})[0], 201)

    def api_rows(self, eco="", limit=50):
        q = "?limit=%d" % limit + ("&ecosystem=" + eco if eco else "")
        st, body = self.get("/exposures" + q, OPS)
        self.assertEqual(st, 200, body)
        return body["exposures"]

    # browser helpers ---------------------------------------------------------------------------
    def tid(self, name):
        return 'document.querySelector(\'[data-testid="%s"]\')' % name

    def visible_js(self, name):
        return ("(function(){var e=%s;if(!e)return false;var s=getComputedStyle(e);"
                "return s.display!=='none'&&s.visibility!=='hidden'&&e.getClientRects().length>0;})()" % self.tid(name))

    def visible(self, name):
        return bool(self.b.ev(self.visible_js(name)))

    def text(self, name):
        return self.b.ev("(function(){var e=%s;return e?e.textContent.trim():null;})()" % self.tid(name))

    def visible_fleet_elements(self):
        return self.b.ev("""Array.from(document.querySelectorAll('[data-testid]')).filter(function(e){
            var t=e.getAttribute('data-testid');
            if(!(t.indexOf('summary-')===0||t.indexOf('exposure-')===0))return false;
            var s=getComputedStyle(e);
            return s.display!=='none'&&s.visibility!=='hidden'&&e.getClientRects().length>0;
        }).map(function(e){return e.getAttribute('data-testid');})""")

    def open_page(self):
        self.b.goto("http://127.0.0.1:%d/dashboard" % self.srv.port)
        self.assertTrue(self.b.wait(self.tid("dashboard-token") + " && " + self.tid("dashboard-open"), 10),
                        "token input or open button missing")

    def type_token(self, tok):
        self.b.ev("""(function(){var e=%s;e.focus();e.value=%s;
            e.dispatchEvent(new Event('input',{bubbles:true}));e.dispatchEvent(new Event('change',{bubbles:true}));})()"""
                  % (self.tid("dashboard-token"), json.dumps(tok)))

    def click(self, name):
        self.b.ev("%s.click()" % self.tid(name))

    def choose(self, eco):
        self.b.ev("""(function(){var e=%s;e.value=%s;
            e.dispatchEvent(new Event('input',{bubbles:true}));e.dispatchEvent(new Event('change',{bubbles:true}));})()"""
                  % (self.tid("exposures-ecosystem"), json.dumps(eco)))

    def row_ids(self):
        return self.b.ev("""(function(){var c=%s;if(!c)return null;
            return Array.from(c.children).map(function(e){return e.getAttribute('data-testid');});})()""" % self.tid("exposures"))

    def expect_rows(self, eco):
        want = ["exposure-%s/%s" % (e["deployment_id"], e["advisory_id"]) for e in self.api_rows(eco)]
        ok = self.b.wait("(function(){var c=%s;if(!c)return false;return JSON.stringify(Array.from(c.children).map("
                         "function(e){return e.getAttribute('data-testid');}))===%s;})()"
                         % (self.tid("exposures"), json.dumps(json.dumps(want, separators=(',', ':')))), 10)
        self.assertTrue(ok, "rows differ.\nwant %s\n got %s" % (want[:6], (self.row_ids() or [])[:6]))
        return self.api_rows(eco)

    def login(self, tok=OPS):
        self.open_page()
        self.type_token(tok)
        self.click("dashboard-open")

    # tests -------------------------------------------------------------------------------------
    def test_s16_before_open_nothing_of_the_fleet_is_visible(self):
        self.fleet()
        self.open_page()
        self.assertEqual(self.visible_fleet_elements(), [])
        self.assertFalse(self.visible("dashboard-error"))
        self.assertTrue(self.visible("dashboard-token") and self.visible("dashboard-open"))

    def test_s16_wrong_token_shows_error_and_no_fleet(self):
        self.fleet()
        for tok in ("bogus", "", T1, FEED, SCANNER):
            with self.subTest(token=tok):
                self.open_page()
                self.type_token(tok)
                self.click("dashboard-open")
                self.assertTrue(self.b.wait(self.visible_js("dashboard-error"), 10), "no visible error")
                self.assertTrue(self.text("dashboard-error"), "error has no message")
                self.assertEqual(self.visible_fleet_elements(), [])

    def test_s16_ops_token_shows_summary_equal_to_api(self):
        self.fleet()
        self.login()
        self.assertTrue(self.b.wait(self.visible_js("summary-risk"), 10), "summary not shown")
        st, summary = self.get("/summary", OPS)
        self.assertEqual(st, 200)
        self.assertGreater(summary["open_exposures"], 50)
        self.assertGreater(summary["overdue"], 0)
        self.assertGreater(summary["exploited_open"], 0)
        for key, tid in (("day", "summary-day"), ("open_exposures", "summary-open-exposures"),
                         ("overdue", "summary-overdue"), ("exploited_open", "summary-exploited-open"),
                         ("risk", "summary-risk")):
            with self.subTest(field=key):
                self.assertTrue(self.visible(tid))
                txt = self.text(tid)
                self.assertRegex(txt, r"^[0-9]+$")
                self.assertEqual(int(txt), summary[key])
        self.assertFalse(self.visible("dashboard-error"))

    def test_s16_first_50_rows_in_api_order_with_fields(self):
        self.fleet()
        self.login()
        rows = self.expect_rows("")
        self.assertEqual(len(rows), 50)
        self.assertTrue(self.api_rows("", 500)[50:], "fixture must have more than 50 exposures")
        states = set()
        for e in rows:
            base = "exposure-%s/%s" % (e["deployment_id"], e["advisory_id"])
            with self.subTest(row=base):
                self.assertTrue(self.visible(base))
                self.assertEqual(self.text(base + "-package"), "%s %s" % (e["ecosystem"], e["package"]))
                self.assertEqual(self.text(base + "-version"), e["version"])
                self.assertEqual(self.text(base + "-due"), str(e["fix_by"]))
                want = "exploited" if e["exploited"] else "overdue" if e["overdue"] else "open"
                states.add(want)
                self.assertEqual(self.text(base + "-state"), want)
        self.assertEqual(states, {"exploited", "overdue", "open"})

    def test_s16_ecosystem_select_options_and_filtering(self):
        self.fleet()
        self.login()
        self.expect_rows("")
        opts = self.b.ev("Array.from(%s.options).map(function(o){return o.value;})" % self.tid("exposures-ecosystem"))
        self.assertEqual(opts, ECOSYSTEMS)
        for eco in ("heron", "crane", "wren", "plain", ""):
            with self.subTest(eco=eco):
                self.choose(eco)
                rows = self.expect_rows(eco)
                if eco:
                    self.assertTrue(rows)
                    for e in rows:
                        self.assertEqual(e["ecosystem"], eco)
                        base = "exposure-%s/%s" % (e["deployment_id"], e["advisory_id"])
                        self.assertEqual(self.text(base + "-package"), "%s %s" % (eco, e["package"]))

    def test_s16_refresh_keeps_token_and_filter_and_picks_up_changes(self):
        self.fleet()
        self.login()
        self.expect_rows("")
        self.choose("crane")
        self.expect_rows("crane")
        before = int(self.text("summary-open-exposures"))
        self.adv("AC2", "crane", "libz", "1.0-1", "1.1-1", 80, day=21)
        self.click("dashboard-refresh")
        want = self.expect_rows("crane")
        self.assertIn("AC2", [e["advisory_id"] for e in want])
        self.assertTrue(self.b.wait("parseInt(%s.textContent.trim(),10)===%d" % (
            self.tid("summary-open-exposures"), self.get("/summary", OPS)[1]["open_exposures"]), 10))
        self.assertGreater(int(self.text("summary-open-exposures")), before)
        self.assertEqual(self.b.ev(self.tid("dashboard-token") + ".value"), OPS)
        self.assertEqual(self.b.ev(self.tid("exposures-ecosystem") + ".value"), "crane")
        self.assertFalse(self.visible("dashboard-error"))

    def test_s16_bad_token_after_good_hides_the_fleet_again(self):
        self.fleet()
        self.login()
        self.expect_rows("")
        self.type_token("bogus")
        self.click("dashboard-open")
        self.assertTrue(self.b.wait(self.visible_js("dashboard-error"), 10))
        self.assertTrue(self.b.wait("(function(){return true;})()", 1))
        self.assertEqual(self.visible_fleet_elements(), [])

    def test_s16_good_token_after_bad_clears_the_error(self):
        self.fleet()
        self.open_page()
        self.type_token("bogus")
        self.click("dashboard-open")
        self.assertTrue(self.b.wait(self.visible_js("dashboard-error"), 10))
        self.type_token(OPS)
        self.click("dashboard-open")
        self.assertTrue(self.b.wait(self.visible_js("summary-risk"), 10))
        self.assertFalse(self.visible("dashboard-error"))

    def test_s16_empty_fleet_shows_zero_summary_and_no_rows(self):
        self.login()
        self.assertTrue(self.b.wait(self.visible_js("summary-risk"), 10))
        for tid in ("summary-day", "summary-open-exposures", "summary-overdue", "summary-exploited-open", "summary-risk"):
            self.assertEqual(self.text(tid), "0", tid)
        self.assertEqual(self.row_ids(), [])

    def test_s16_page_requests_only_this_host(self):
        self.fleet()
        self.login()
        self.expect_rows("")
        self.b.pump(0.3)
        urls = self.b.request_urls()
        self.assertTrue(urls)
        for u in urls:
            p = urlparse(u)
            if p.scheme in ("data", "blob", "about"):
                continue
            self.assertEqual(p.netloc, "127.0.0.1:%d" % self.srv.port, u)


if __name__ == "__main__":
    unittest.main()
