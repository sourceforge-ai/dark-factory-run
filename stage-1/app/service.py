"""The request pipeline (spec section 4 order), journaling and replay. No HTTP in here."""
import hashlib
import importlib
import importlib.util
import json
import os
import re
import sys
from urllib.parse import parse_qs, unquote

from app import handlers, store
from app.core import ApiError, Ctx, invalid, not_found
from app.journal import Journal
from app.validate import valid_key

DOMAIN_ROUTES = []                       # domain routes (W4) live in app/routes.py, when present
if importlib.util.find_spec("app.routes") is not None:
    DOMAIN_ROUTES = list(importlib.import_module("app.routes").ROUTES)

ROUTES = handlers.ROUTES + DOMAIN_ROUTES


def _canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


class Service:
    def __init__(self, data_dir):
        self.journal = Journal(data_dir)
        self.state = store.empty_state()
        self._replay()

    # -- startup ------------------------------------------------------------------------
    @staticmethod
    def _accept(rec):
        k = rec.get("k")
        if k == "reset":
            return isinstance(rec.get("world"), dict)
        if k == "import":
            return isinstance(rec.get("doc"), dict)
        if k == "req":
            return ("s" in rec and "r" in rec and isinstance(rec.get("m"), str) and isinstance(rec.get("t"), str)
                    and isinstance(rec.get("b"), str) and isinstance(rec.get("a"), (str, type(None)))
                    and isinstance(rec.get("i"), (str, type(None))))
        return False

    def _replay(self):
        for rec in self.journal.load(self._accept):
            k = rec["k"]
            try:
                if k == "reset":
                    self.state = store.state_from_world(rec["world"])
                elif k == "import":
                    self.state = store.state_from_doc(rec["doc"])
                else:
                    self.handle(rec["m"], rec["t"], rec["a"], rec["i"], rec["b"].encode("utf-8"),
                                replay=(rec["s"], rec["r"]))
            except ApiError as e:   # cannot happen for records this service wrote
                sys.stderr.write("journal record rejected on replay: %s\n" % e.message)

    # -- one request --------------------------------------------------------------------
    def handle(self, method, target, auth, key, raw, replay=False):
        """Returns (status, payload) where payload is a JSON-serialisable object or None.
        The caller holds the service lock."""
        try:
            return self._handle(method, target, auth, key, raw, replay)
        except ApiError as e:
            return e.status, {"error": {"code": e.code, "message": e.message}}
        except RecursionError:
            return 422, {"error": {"code": "validation_failed", "message": "nested too deeply"}}

    def _handle(self, method, target, auth, key, raw, replay):
        path, _, qs = target.partition("?")
        if path.startswith("/_test/"):
            return self._test(method, path, raw)
        if path == "/health" and method == "GET":
            return 200, {"status": "ok"}
        route, params = None, None
        for r in ROUTES:
            if r.method == method:
                m = r.regex.match(path)
                if m:
                    route, params = r, {k: unquote(v) for k, v in m.groupdict().items()}
                    break
        if route is None:
            raise not_found("no such endpoint")
        st = self.state
        # 1. token  2. what the caller may do
        identity = None
        if auth is not None and auth.startswith("Bearer "):
            identity = st["tokens"].get(auth[7:])
        if identity is None:
            raise ApiError(401, "unauthenticated", "missing or unknown token")
        ctx = Ctx(st, params, parse_qs(qs, keep_blank_values=True), identity)
        if ctx.role not in route.roles:
            raise ApiError(403, "forbidden", "this caller may not make this request")
        # 3. ids in the path
        if route.check:
            route.check(ctx)
        # 4. body
        body = None
        if method == "POST":
            try:
                body = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                raise invalid("the body is not valid JSON")
            if not isinstance(body, dict):
                raise invalid("the body must be a JSON object")
        data = route.validate(ctx, body) if route.validate else body
        if not route.keyed:
            return route.execute(ctx, data)
        # 5. repeated key
        if not valid_key(key):
            raise invalid("Idempotency-Key must be 1 to 200 printable ASCII characters")
        fp = hashlib.sha256((path + "\n" + _canon(body)).encode("utf-8")).hexdigest()
        scope = st["idem"].setdefault(identity, {})
        rec = scope.get(key)
        if rec is not None:
            if rec["fp"] != fp:
                raise ApiError(409, "idempotency_key_reuse", "that key was used for another request")
            return rec["status"], rec["resp"]
        # 6. stale_time  7. state errors; the answer from here on is stored
        if replay:      # restart: the journal holds the response; do not recompute it
            status, payload = replay
            if status in (200, 201):
                if route.restore:
                    route.restore(ctx, data, status, payload)
                else:
                    route.execute(ctx, data)
                if data["day"] > st["highest_day"]:
                    st["highest_day"] = data["day"]
        else:
            try:
                if data["day"] < st["highest_day"]:
                    raise ApiError(409, "stale_time", "day is lower than the highest accepted day")
                status, payload = route.execute(ctx, data)
                if status in (200, 201) and data["day"] > st["highest_day"]:
                    st["highest_day"] = data["day"]
            except ApiError as e:
                status, payload = e.status, {"error": {"code": e.code, "message": e.message}}
        scope[key] = {"fp": fp, "status": status, "resp": payload}
        if not replay:
            self._journal({"k": "req", "m": method, "t": target, "a": auth, "i": key,
                           "b": raw.decode("utf-8"), "s": status, "r": payload})
        return status, payload

    def _journal(self, rec, replace=False):
        try:
            if replace:
                self.journal.replace_with(rec)
            else:
                self.journal.append(rec)
        except OSError as e:
            # The in-memory state is ahead of the disk: never answer. Exit; restart replays the journal.
            sys.stderr.write("journal write failed: %s\n" % e)
            sys.stderr.flush()
            os._exit(70)

    # -- /_test ---------------------------------------------------------------------------
    def _test(self, method, path, raw):
        if method == "GET" and path == "/_test/export":
            return 200, store.export_doc(self.state)
        if method == "POST" and path in ("/_test/reset", "/_test/import"):
            try:
                body = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                raise invalid("the body is not valid JSON")
            if path == "/_test/reset":
                new = store.state_from_world(body)
                rec = {"k": "reset", "world": body}
            else:
                new = store.state_from_doc(body)
                rec = {"k": "import", "doc": body}
            self.state = new
            self._journal(rec, replace=True)
            return 204, None
        raise not_found("no such endpoint")
