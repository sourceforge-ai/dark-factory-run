"""State (collections of JSON values with an undo log), the journal and export/import."""
import copy
import hashlib
import json
import os

FORMAT = "exposure-export"
VERSION = 3          # stage 3; versions 1 and 2 are stage-1 and stage-2 exports (see migrate.py)


class State:
    """data: {collection: {str key: JSON value}}. Mutate only with put/delete (journaled).
    get returns a copy; peek/items return live objects that must not be mutated."""

    def __init__(self):
        self.data = {}
        self.day = 0          # highest accepted day (managed by the server)
        self.idem = {}        # (caller, key) -> [fingerprint, status, body]
        self.ops = None
        self.undo = None
        self.epoch = 0        # bumped when data changes behind the back of derived caches
        self.ver = {}         # collection -> number of writes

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

    def _apply(self, op):
        c = self.data.setdefault(op[1], {})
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
            else:
                self.data[coll][key] = old
        touched = bool(self.undo)
        self.ops = self.undo = None
        if touched:
            self.epoch += 1

    # snapshots
    def snapshot(self):
        return {"data": self.data, "day": self.day,
                "idem": [[c, k] + v for (c, k), v in self.idem.items()]}

    def load(self, snap):
        self.data = snap["data"]
        self.day = snap["day"]
        self.idem = {(e[0], e[1]): [e[2], e[3], e[4]] for e in snap["idem"]}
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


_MISSING = object()


def _canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _sum(snapshot, version=VERSION):
    return hashlib.sha256(("exposure-v%d|" % version + _canon(snapshot)).encode()).hexdigest()


def export_doc(state):
    snap = state.snapshot()
    return {"format": FORMAT, "version": VERSION, "snapshot": snap, "checksum": _sum(snap)}


def parse_export(doc):
    """Returns the snapshot or None when doc is not an export this service produced."""
    try:
        if not isinstance(doc, dict) or set(doc) != {"format", "version", "snapshot", "checksum"}:
            return None
        version = doc["version"]
        if doc["format"] != FORMAT or isinstance(version, bool) or version not in (1, 2, VERSION):
            return None
        snap = doc["snapshot"]
        if not isinstance(snap, dict) or set(snap) != {"data", "day", "idem"}:
            return None
        if doc["checksum"] != _sum(snap, version):
            return None
        if not isinstance(snap["data"], dict) or not isinstance(snap["idem"], list):
            return None
        if not all(isinstance(c, dict) for c in snap["data"].values()):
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
            snap = migrate.from_stage2(snap)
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
