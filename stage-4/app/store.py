"""State (collections of JSON values with an undo log), the journal and export/import."""
import base64
import copy
import hashlib
import json
import os
import zlib

FORMAT = "exposure-export"
VERSION = 4          # stage 4; versions 1-3 are older exports (see migrate.py)
SHARDS = 256         # a collection is exported as up to SHARDS compressed blobs (see State.export_text)
CHUNK = 128          # idempotency records per compressed blob
# The primary data stays readable JSON in an export (small); the bulky derived/history collections and the
# idempotency records are the compressed blobs.
READABLE = frozenset(["teams", "deployments", "tokens", "tokens_seen", "releases", "advisories", "hist_meta"])


class State:
    """data: {collection: {str key: JSON value}}. Mutate only with put/delete (journaled).
    get returns a copy; peek/items return live objects that must not be mutated."""

    def __init__(self):
        self.data = {}
        self.day = 0          # highest accepted day (managed by the server)
        self.idem = {}        # (caller, key) -> [fingerprint, status, body]
        self.ops = None
        self.undo = None
        self.seq = 0          # acceptance counter: number of accepted day-carrying requests
        self.cur_seq = 0      # the number the request being handled gets if it is accepted
        self.epoch = 0        # bumped when data changes behind the back of derived caches
        self.ver = {}         # collection -> number of writes
        self.shard_keys = {}  # (coll, shard) -> set of keys, kept in step with data
        self.dirty = set()    # (coll, shard) whose blob is stale
        self.blobs = {}       # (coll, shard) -> base64(zlib(canonical json {key: record}))
        self.idem_blobs = []  # compressed blobs of full chunks of idem entries (insertion order)
        self.idem_done = 0    # number of idem entries covered by idem_blobs

    # reads
    def has(self, coll, key):
        return key in self.data.get(coll, ())

    def get(self, coll, key, default=None):
        return copy.deepcopy(self.data.get(coll, {}).get(key, default))

    def peek(self, coll, key, default=None):
        return self.data.get(coll, {}).get(key, default)

    def keys(self, coll):
        return list(self.data.get(coll, ()))

    def items(self, coll):
        return list(self.data.get(coll, {}).items())

    def count(self, coll):
        return len(self.data.get(coll, ()))

    # writes
    def put(self, coll, key, value):
        if not isinstance(key, str):
            raise TypeError("keys are strings")
        value = json.loads(json.dumps(value))
        self._apply(["put", coll, key, value])

    def delete(self, coll, key):
        if key in self.data.get(coll, ()):
            self._apply(["del", coll, key])

    def _touch(self, coll, key, present):
        sh = (coll, zlib.crc32(key.encode()) % SHARDS)
        if present:
            self.shard_keys.setdefault(sh, set()).add(key)
        else:
            self.shard_keys.get(sh, set()).discard(key)
        self.dirty.add(sh)

    def _apply(self, op):
        c = self.data.setdefault(op[1], {})
        self._touch(op[1], op[2], op[0] == "put")
        self.ver[op[1]] = self.ver.get(op[1], 0) + 1
        if self.undo is not None:
            self.undo.append((op[1], op[2], c.get(op[2], _MISSING)))
            self.ops.append(op)
        if op[0] == "put":
            c[op[2]] = op[3]
        else:
            c.pop(op[2], None)

    def begin(self):
        self.ops, self.undo = [], []

    def commit(self):
        ops = self.ops
        self.ops = self.undo = None
        return ops

    def rollback(self):
        for coll, key, old in reversed(self.undo):
            if old is _MISSING:
                self.data[coll].pop(key, None)
                self._touch(coll, key, False)
            else:
                self.data[coll][key] = old
                self._touch(coll, key, True)
        touched = bool(self.undo)
        self.ops = self.undo = None
        if touched:
            self.epoch += 1

    # compact export ------------------------------------------------------------------------------
    def _shard_blob(self, coll, shard):
        c = self.data.get(coll, {})
        keys = sorted(self.shard_keys.get((coll, shard), ()))
        text = "{%s}" % ",".join("%s:%s" % (json.dumps(k), _canon(c[k])) for k in keys)
        return base64.b64encode(zlib.compress(text.encode(), 1)).decode()

    def refresh_one(self):
        """Recompress one stale shard or full idem chunk; False when everything is current."""
        while self.dirty:
            sh = self.dirty.pop()
            if sh[0] not in READABLE:
                self.blobs[sh] = self._shard_blob(*sh)
                return True
        entries = list(self.idem.items())
        if len(entries) - self.idem_done >= CHUNK:
            lo = self.idem_done
            self.idem_blobs.append(_blob([[k[0], k[1]] + v for k, v in entries[lo:lo + CHUNK]]))
            self.idem_done = lo + CHUNK
            return True
        return False

    def export_text(self):
        """The canonical text of the snapshot: json.dumps(snap, sort_keys=True, separators=(",", ":"))
        of {"data", "day", "idem"} where big collections and the idempotency records are replaced by
        {"$z": [base64(zlib(json)), ...]} blobs (expanded again by parse_export)."""
        while self.refresh_one():
            pass
        parts = []
        data = dict(self.data)
        data["hist_meta"] = dict(data.get("hist_meta", {}), seq={"n": self.seq})
        for coll in sorted(data):
            if coll in READABLE:
                parts.append("%s:%s" % (json.dumps(coll), _canon(data[coll])))
                continue
            blobs = [self.blobs[(coll, sh)] for sh in range(SHARDS) if self.shard_keys.get((coll, sh))]
            if blobs:
                parts.append('%s:{"$z":[%s]}' % (json.dumps(coll), ",".join('"%s"' % b for b in blobs)))
            else:
                parts.append('%s:{}' % json.dumps(coll))
        entries = list(self.idem.items())
        blobs = list(self.idem_blobs)
        if len(entries) > self.idem_done:
            blobs.append(_blob([[k[0], k[1]] + v for k, v in entries[self.idem_done:]]))
        return '{"data":{%s},"day":%d,"idem":{"$z":[%s]}}' % (
            ",".join(parts), self.day, ",".join('"%s"' % b for b in blobs))

    # snapshots
    def snapshot(self):
        data = dict(self.data)
        data["hist_meta"] = dict(data.get("hist_meta", {}), seq={"n": self.seq})
        return {"data": data, "day": self.day,
                "idem": [[c, k] + v for (c, k), v in self.idem.items()]}

    def load(self, snap):
        self.data = snap["data"]
        self.day = snap["day"]
        self.seq = ((snap["data"].get("hist_meta") or {}).get("seq") or {}).get("n", 0)
        self.idem = {(e[0], e[1]): [e[2], e[3], e[4]] for e in snap["idem"]}
        self.shard_keys, self.dirty, self.blobs = {}, set(), {}
        self.idem_blobs, self.idem_done = [], 0
        for coll, c in self.data.items():
            for key in c:
                self._touch(coll, key, True)
        self.epoch += 1

    def replay(self, rec):
        self.epoch += 1
        for op in rec["ops"]:
            self._apply(op)
        if rec.get("idem"):
            e = rec["idem"]
            self.idem[(e[0], e[1])] = [e[2], e[3], e[4]]
        if rec.get("day") is not None:
            self.day = rec["day"]
        if rec.get("seq"):
            self.seq = rec["seq"]


_MISSING = object()


def _canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _sum(snapshot, version=VERSION):
    return hashlib.sha256(("exposure-v%d|" % version + _canon(snapshot)).encode()).hexdigest()


def _blob(obj):
    return base64.b64encode(zlib.compress(_canon(obj).encode(), 1)).decode()


def idem_body(state, body):
    """The response body of an idempotency record: a plan response is stored as a reference to the plan
    ({"$plan": "<day>"}), so the plan is not kept twice."""
    if isinstance(body, dict) and len(body) == 1 and "$plan" in body:
        return {"plan": state.peek("plans", body["$plan"])}
    return body


def export_bytes(state):
    """The export document as JSON bytes (compact: big collections and idempotency records are compressed
    blobs); the checksum covers the canonical snapshot text exactly as written."""
    snap = state.export_text()
    digest = hashlib.sha256(("exposure-v%d|" % VERSION + snap).encode()).hexdigest()
    return ('{"checksum":"%s","format":"%s","snapshot":%s,"version":%d}' % (digest, FORMAT, snap, VERSION)).encode()


def _expand(snap):
    """Replace {"$z": [blobs]} collections and idempotency records by what they hold; None if damaged."""
    try:
        data = {}
        for coll, val in snap["data"].items():
            if isinstance(val, dict) and set(val) == {"$z"}:
                merged = {}
                for b in val["$z"]:
                    merged.update(json.loads(zlib.decompress(base64.b64decode(b, validate=True))))
                val = merged
            data[coll] = val
        idem = snap["idem"]
        if isinstance(idem, dict):
            if set(idem) != {"$z"}:
                return None
            idem = []
            for b in snap["idem"]["$z"]:
                idem.extend(json.loads(zlib.decompress(base64.b64decode(b, validate=True))))
        return {"data": data, "day": snap["day"], "idem": idem}
    except (ValueError, TypeError, KeyError, AttributeError, zlib.error, RecursionError):
        return None


def export_doc(state):
    snap = state.snapshot()
    return {"format": FORMAT, "version": VERSION, "snapshot": snap, "checksum": _sum(snap)}


def parse_export(doc):
    """Returns the snapshot or None when doc is not an export this service produced."""
    try:
        if not isinstance(doc, dict) or set(doc) != {"format", "version", "snapshot", "checksum"}:
            return None
        version = doc["version"]
        if doc["format"] != FORMAT or isinstance(version, bool) or version not in (1, 2, 3, VERSION):
            return None
        snap = doc["snapshot"]
        if not isinstance(snap, dict) or set(snap) != {"data", "day", "idem"}:
            return None
        if doc["checksum"] != _sum(snap, version):
            return None
        if not isinstance(snap["data"], dict) or not isinstance(snap["idem"], (list, dict)):
            return None
        if not all(isinstance(c, dict) for c in snap["data"].values()):
            return None
        snap = _expand(snap)
        if snap is None or not all(isinstance(c, dict) for c in snap["data"].values()):
            return None
        d = snap["day"]
        if not isinstance(d, int) or isinstance(d, bool) or d < 0:
            return None
        for e in snap["idem"]:
            if not isinstance(e, list) or len(e) != 5:
                return None
        if version < VERSION:
            from . import migrate
            if version == 1:
                snap = migrate.from_stage1(snap)
            if version < 3:
                snap = migrate.from_stage2(snap)
            snap = migrate.from_stage3(snap)
        return snap
    except RecursionError:
        return None


class Journal:
    """Append-only JSON-lines file; fsync before returning."""

    def __init__(self, directory):
        os.makedirs(directory, exist_ok=True)
        self.dir = directory
        self.path = os.path.join(directory, "journal.log")
        self.fh = None

    def read(self):
        """Valid records in order; a torn or garbage tail is cut off the file."""
        recs, good = [], 0
        if os.path.exists(self.path):
            with open(self.path, "rb") as f:
                raw = f.read()
            pos = 0
            while True:
                nl = raw.find(b"\n", pos)
                if nl < 0:
                    break
                try:
                    rec = json.loads(raw[pos:nl].decode("utf-8"))
                except (ValueError, RecursionError):
                    break
                if not isinstance(rec, dict) or rec.get("t") not in ("load", "req"):
                    break
                recs.append(rec)
                pos = good = nl + 1
            if good != len(raw):
                with open(self.path, "r+b") as f:
                    f.truncate(good)
                    f.flush()
                    os.fsync(f.fileno())
        self.fh = open(self.path, "ab")
        return recs

    def append(self, rec):
        self.fh.write((json.dumps(rec, separators=(",", ":")) + "\n").encode())
        self.fh.flush()
        os.fsync(self.fh.fileno())

    def rewrite(self, rec):
        """Atomically replace the whole journal with one record."""
        tmp = self.path + ".tmp"
        with open(tmp, "wb") as f:
            f.write((json.dumps(rec, separators=(",", ":")) + "\n").encode())
            f.flush()
            os.fsync(f.fileno())
        if self.fh:
            self.fh.close()
        os.replace(tmp, self.path)
        try:
            fd = os.open(self.dir, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError:
            pass
        self.fh = open(self.path, "ab")
