"""HTTP front end: one global lock, journal-before-response, replay at start."""
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote

from . import admin, dashboard, history
from .api import ApiError, bad, is_day
from .domain import ROUTES
from .store import Journal, State, export_bytes, idem_body, parse_export

KEY_OK = lambda k: 1 <= len(k) <= 200 and all(0x20 <= ord(c) <= 0x7E for c in k)


class Caller:
    def __init__(self, ident):
        self.ident = ident
        self.role = "team" if ident.startswith("team:") else ident
        self.team_id = ident[5:] if self.role == "team" else None


class Ctx:
    def __init__(self, state, query, caller):
        self.state, self.query, self.caller = state, query, caller


class RawJson(bytes):
    """A response body that is already serialized JSON."""


def err(status, code, message=""):
    return status, {"error": {"code": code, "message": message or code}}


class Service:
    def __init__(self, data_dir):
        self.lock = threading.Lock()
        self.state = State()
        self.journal = Journal(data_dir)
        for rec in self.journal.read():
            if rec["t"] == "load":
                self.state.load(rec["snap"])
            else:
                self.state.replay(rec)
        self.routes = [(r.segs, r) for r in ROUTES.values()]
        while self.state.refresh_one():       # compressed export blobs are ready before the first request
            pass
        threading.Thread(target=self.warm, daemon=True).start()

    def warm(self):
        """Keep the compressed export blobs current in small slices, so GET /_test/export stays fast."""
        while True:
            with self.lock:
                busy = self.state.refresh_one()
            time.sleep(0.005 if busy else 0.25)

    # -- helpers
    @staticmethod
    def parse(raw):
        try:
            return json.loads(raw.decode("utf-8"))
        except (ValueError, RecursionError):
            raise bad("malformed JSON body")

    def match(self, method, path):
        segs = path.strip("/").split("/") if path.startswith("/") else None
        if segs is None:
            return None, False
        seen = False
        for rs, route in self.routes:
            if len(rs) != len(segs):
                continue
            params = {}
            for a, b in zip(rs, segs):
                if a.startswith("{"):
                    if b == "":
                        break
                    params[a[1:-1]] = unquote(b)
                elif a != b:
                    break
            else:
                seen = True
                if route.method == method:
                    return (route, params), True
        return None, seen

    def authenticate(self, auth):
        if auth and auth.startswith("Bearer "):
            ident = self.state.peek("tokens", auth[7:])
            if ident:
                return Caller(ident)
        raise ApiError(401, "unauthenticated", "missing or unknown token")

    # -- entry point
    def handle(self, method, target, auth, key, raw):
        path, _, qs = target.partition("?")
        try:
            if path == "/dashboard" and method == "GET":
                return dashboard.get_page()
            if path == "/health" and method == "GET":
                return 200, {"status": "ok"}
            if path.startswith("/_test/"):
                with self.lock:
                    return self.test_endpoint(method, path, raw)
            m, seen = self.match(method, path)
            if not m:
                return err(405 if seen else 404, "method_not_allowed" if seen else "not_found")
            with self.lock:
                return self.dispatch(m[0], m[1], qs, auth, key, raw)
        except ApiError as e:
            return err(e.status, e.code, e.message)

    def test_endpoint(self, method, path, raw):
        if path == "/_test/export" and method == "GET":
            return 200, RawJson(export_bytes(self.state))
        if path in ("/_test/reset", "/_test/import") and method == "POST":
            body = self.parse(raw)
            try:
                if path == "/_test/reset":
                    snap = admin.build_world(body)
                else:
                    snap = parse_export(body)
                    if snap is None:
                        raise bad("not an export of this service")
                    if "seq" not in (snap["data"].get("hist_meta") or {}):
                        snap = history.upgrade(snap)
            except RecursionError:
                raise bad("too deep")
            self.journal.rewrite({"t": "load", "snap": snap})
            self.state.load(snap)
            while self.state.refresh_one():       # import may take 10 s; the next export is then fast
                pass
            return 204, None
        return err(404, "not_found")

    def dispatch(self, route, params, qs, auth, key, raw):
        st = self.state
        caller = self.authenticate(auth)
        if caller.role not in route.roles:
            raise ApiError(403, "forbidden", "not allowed")
        for name, val in params.items():
            if name == "deployment_id":
                d = st.peek("deployments", val)
                if d is None or (caller.role == "team" and d["team_id"] != caller.team_id):
                    raise ApiError(404, "not_found", "unknown deployment")
            elif name == "advisory_id" and not st.has("advisories", val):
                raise ApiError(404, "not_found", "unknown advisory")
        ctx = Ctx(st, parse_qs(qs, keep_blank_values=True), caller)
        body = None
        if route.method == "POST":
            body = self.parse(raw)
        if route.validate:
            route.validate(ctx, params, body)
        elif route.method == "POST" and not isinstance(body, dict):
            raise bad("body must be an object")
        if route.day and not is_day(body.get("day") if isinstance(body, dict) else None):
            raise bad("day must be an integer >= 0")
        fp = None
        if route.idempotent:
            if key is None or not KEY_OK(key):
                raise bad("Idempotency-Key header required (1-200 printable ASCII)")
            try:
                fp = route.method + " " + "/" + "/".join(
                    unquote(s) for s in route.pattern.strip("/").split("/")
                ) + "|" + json.dumps(params, sort_keys=True) + "|" + json.dumps(
                    body, sort_keys=True, separators=(",", ":"))
            except RecursionError:
                raise bad("too deep")
            prev = st.idem.get((caller.ident, key))
            if prev:
                if prev[0] != fp:
                    raise ApiError(409, "idempotency_key_reuse", "key used for another request")
                return prev[1], idem_body(st, prev[2])
        st.begin()
        try:
            low = st.day - route.late
            if route.late:
                low = max(low, history.late_floor(st))
            st.cur_seq = st.seq + 1
            if route.day and body["day"] < low:
                status, out = err(409, "stale_time", "day is lower than the highest accepted day")
            elif route.handler is None:
                status, out = err(501, "not_implemented")
            else:
                try:
                    status, out = route.handler(ctx, caller, params, body)
                except ApiError as e:
                    status, out = err(e.status, e.code, e.message)
            if status >= 400:
                st.rollback()
                st.begin()
            new_day = None
            accepted = status in (200, 201) and route.day
            if accepted and body["day"] > st.day:
                new_day = body["day"]
                history.note_rise(st, new_day, st.cur_seq)
            entry = None
            if route.idempotent and status != 501:
                stored = out
                if route.pattern == "/plans" and status == 201:
                    stored = {"$plan": str(out["plan"]["day"])}     # the plan itself is kept in "plans"
                entry = [caller.ident, key, fp, status, stored]
            ops = st.ops
            if ops or entry or new_day is not None:
                self.journal.append({"t": "req", "ops": ops, "idem": entry, "day": new_day,
                                     "seq": st.cur_seq if accepted else None})
            st.commit()
        except BaseException:
            if st.undo is not None:
                st.rollback()
            raise
        if True:
            if entry:
                st.idem[(entry[0], entry[1])] = [fp, status, entry[4]]
            if new_day is not None:
                st.day = new_day
            if accepted:
                st.seq = st.cur_seq
        return status, out


def make_handler(service):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 30

        def log_message(self, *a):
            pass

        def run(self):
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = 0
            raw = self.rfile.read(n) if n > 0 else b""
            try:
                status, body = service.handle(self.command, self.path, self.headers.get("Authorization"),
                                              self.headers.get("Idempotency-Key"), raw)
            except Exception:
                status, body = err(500, "internal", "internal error")
            raw_json = isinstance(body, RawJson)
            html = isinstance(body, bytes) and not raw_json
            data = body if isinstance(body, bytes) else b"" if body is None else json.dumps(body).encode()
            self.send_response(status)
            if body is not None:
                self.send_header("Content-Type", "text/html; charset=utf-8" if html else "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = run

    return H


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 256
    allow_reuse_address = True


def serve(port, data_dir):
    service = Service(data_dir)
    Server(("0.0.0.0", port), make_handler(service)).serve_forever()
