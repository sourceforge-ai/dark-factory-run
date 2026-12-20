"""Black-box helpers: start `python -m app.server` from stage-1/ and talk HTTP to it."""
import http.client
import itertools
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

STAGE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

FEED, SCANNER, OPS = "feed-tok", "scan-tok", "ops-tok"
T1, T2 = "team1-tok", "team2-tok"

WORLD = {
    "teams": [{"team_id": "t1", "token": T1}, {"team_id": "t2", "token": T2}],
    "deployments": [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
        {"deployment_id": "d2", "team_id": "t1", "criticality": 2, "windows": [1]},
        {"deployment_id": "d3", "team_id": "t2", "criticality": 4, "windows": [0, 1, 2, 3, 4, 5, 6]},
    ],
    "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS,
}

_keys = itertools.count(1)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Server:
    def __init__(self, data_dir=None):
        self.own_dir = data_dir is None
        self.data_dir = data_dir or tempfile.mkdtemp(prefix="exposure-")
        self.port = None
        self.proc = None

    def start(self, wait=20.0):
        self.port = free_port()
        env = dict(os.environ, PORT=str(self.port), DATA_DIR=self.data_dir)
        self.proc = subprocess.Popen([sys.executable, "-m", "app.server"], cwd=STAGE_DIR, env=env,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        end = time.time() + wait
        while time.time() < end:
            if self.proc.poll() is not None:
                raise RuntimeError("server exited with %s" % self.proc.returncode)
            try:
                if self.request("GET", "/health", timeout=1)[0] == 200:
                    return self
            except OSError:
                pass
            time.sleep(0.05)
        self.kill()
        raise RuntimeError("server not healthy in time")

    def kill(self):
        """SIGKILL: no chance to shut down."""
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
        if self.proc:
            self.proc.wait(10)

    def stop(self):
        self.kill()
        if self.own_dir:
            shutil.rmtree(self.data_dir, ignore_errors=True)

    def request(self, method, path, token=None, body=None, headers=None, key=None, raw=None,
                timeout=3):
        """Returns (status, parsed json or None). body is JSON-encoded unless raw bytes given."""
        h = dict(headers or {})
        if token is not None:
            h["Authorization"] = "Bearer " + token
        if key is not None:
            h["Idempotency-Key"] = key
        data = raw
        if body is not None and raw is None:
            data = json.dumps(body).encode()
        if data is not None:
            h.setdefault("Content-Type", "application/json")
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        try:
            conn.request(method, path, body=data, headers=h)
            resp = conn.getresponse()
            payload = resp.read()
        finally:
            conn.close()
        try:
            parsed = json.loads(payload) if payload else None
        except ValueError:
            parsed = None
        return resp.status, parsed

    # conveniences ------------------------------------------------------
    def get(self, path, token):
        return self.request("GET", path, token)

    def post(self, path, token, body, key=None):
        """POST with a fresh Idempotency-Key unless one is given."""
        if key is None:
            key = "k%d" % next(_keys)
        return self.request("POST", path, token, body, key=key)

    def reset(self, world=None):
        st, _ = self.request("POST", "/_test/reset", body=world or WORLD, timeout=10)
        assert st == 204, "reset gave %s" % st


class ServerCase(unittest.TestCase):
    """One server per class, state reset to WORLD before each test."""
    srv = None
    boot_error = None

    @classmethod
    def setUpClass(cls):
        try:
            cls.srv = Server().start()
        except Exception as e:  # reported by every test in setUp, so each one counts as failing
            cls.boot_error = e

    @classmethod
    def tearDownClass(cls):
        if cls.srv:
            cls.srv.stop()

    def setUp(self):
        if self.boot_error:
            self.fail("server did not start: %s" % self.boot_error)
        self.srv.reset()

    # shorthand
    def get(self, path, token):
        return self.srv.get(path, token)

    def post(self, path, token, body, key=None):
        return self.srv.post(path, token, body, key)

    def release(self, package="libz", version="1.0.0", day=0, key=None):
        return self.post("/releases", FEED, {"package": package, "version": version, "day": day}, key)

    def advisory(self, aid="A1", package="libz", ranges=None, severity=75, likelihood=100, day=0):
        ranges = ranges if ranges is not None else [{"introduced": "1.0.0", "fixed": "1.2.0"}]
        return self.post("/advisories", FEED, {"advisory_id": aid, "package": package, "ranges": ranges,
                                               "severity": severity, "likelihood": likelihood, "day": day})

    def scan(self, dep="d1", packages=(("libz", "1.0.0"),), day=0, key=None):
        return self.post("/deployments/%s/scans" % dep, SCANNER,
                         {"day": day, "packages": [{"package": p, "version": v} for p, v in packages]}, key)

    def plan(self, day=0, slots=10, key=None):
        return self.post("/plans", OPS, {"day": day, "slots": slots}, key)

    def assertErr(self, resp, status, code):
        st, body = resp
        self.assertEqual(st, status, body)
        self.assertEqual(body["error"]["code"], code)
        self.assertIsInstance(body["error"]["message"], str)

    def seed(self):
        """libz 1.0.0 and 1.2.0 released, A1 published, d1 scanned on 1.0.0, all day 0."""
        for v in ("1.0.0", "1.2.0"):
            self.assertEqual(self.release(version=v)[0], 201)
        self.assertEqual(self.advisory()[0], 201)
        self.assertEqual(self.scan()[0], 200)
