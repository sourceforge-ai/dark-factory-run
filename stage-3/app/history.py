"""Stage 3 (H2/H3): the past, event-sourced in three journaled collections, read with `as_of`.

  "exp_hist"  key dep\\0adv\\0%08d (instance number of that pair, counting from 0) ->
              {deployment_id, advisory_id, ecosystem, package, opened_day, fix_by, closed_day | None,
               segments: [[from_day, version, via], ...]}      one record per time an exposure was open;
              open at the end of day D when opened_day <= D < closed_day; version/via = last segment with
              from_day <= D (a segment of the same from_day is replaced).
  "dep_hist"  key dep\\0%08d (sequence per deployment) -> {"k": "s", day, packages | null (= as the scan before)}
              for a scan, {"k": "c", day, criticality, windows} for a change (the values after it; day -1 holds
              the values before the first change).
  "hist_meta" key "floor" -> {"day": N}: the highest day of an imported document (earlier days are unknown).
Nothing else is persisted: `Hist` is a derived index (sorted instance keys, per-deployment bisect arrays),
rebuilt when state.epoch changes. No per-day snapshot is kept.
"""
import bisect
import re

from .api import bad

EXP_H, DEP_H, META = "exp_hist", "dep_hist", "hist_meta"
_DAY = re.compile(r"0|[1-9][0-9]*")
_BIG = 1 << 62


def _ikey(dep, adv, idx):
    return "%s\x00%s\x00%08d" % (dep, adv, idx)


class _Dep:
    def __init__(self):
        self.seq = 0
        self.scan_days, self.scan_pk = [], []
        self.chg_days, self.chg_val = [], []

    def add(self, rec):
        self.seq += 1
        if rec["k"] == "s":
            self.scan_days.append(rec["day"])
            self.scan_pk.append(rec["packages"] if rec["packages"] is not None else self.scan_pk[-1])
        else:
            self.chg_days.append(rec["day"])
            self.chg_val.append((rec["criticality"], rec["windows"]))


class Hist:
    def __init__(self, state):
        self.epoch = state.epoch
        self.ver = 0
        self.inst, self.nxt, self.deps = [], {}, {}
        for k, e in state.items(EXP_H):
            idx = int(k[-8:])
            self.inst.append((e["deployment_id"], e["advisory_id"], idx))
            p = (e["deployment_id"], e["advisory_id"])
            self.nxt[p] = max(self.nxt.get(p, 0), idx + 1)
        self.inst.sort()
        for k, e in sorted(state.items(DEP_H)):
            self.dep(k.split("\x00")[0]).add(e)
        f = state.peek(META, "floor")
        self.floor = f["day"] if f else 0
        self.sum, self.sumkey = {}, None

    def dep(self, dep_id):
        d = self.deps.get(dep_id)
        if d is None:
            d = self.deps[dep_id] = _Dep()
        return d


def hist(state):
    h = getattr(state, "hc", None)
    if h is None or h.epoch != state.epoch:
        h = state.hc = Hist(state)
    return h


def _done(state, h):
    h.ver += 1
    h.epoch = state.epoch


# recording --------------------------------------------------------------------------------------
def record_scan(state, dep_id, day, packages):
    h = hist(state)
    d = h.dep(dep_id)
    same = bool(d.scan_pk) and d.scan_pk[-1] == packages
    k = "%s\x00%08d" % (dep_id, d.seq)
    state.put(DEP_H, k, {"k": "s", "day": day, "packages": None if same else packages})
    d.add(state.peek(DEP_H, k))
    _done(state, h)


def record_change(state, dep_id, before, day, criticality, windows):
    """before: (criticality, windows) the deployment had until this change."""
    h = hist(state)
    d = h.dep(dep_id)
    if not d.chg_days:
        k = "%s\x00%08d" % (dep_id, d.seq)
        state.put(DEP_H, k, {"k": "c", "day": -1, "criticality": before[0], "windows": before[1]})
        d.add(state.peek(DEP_H, k))
    k = "%s\x00%08d" % (dep_id, d.seq)
    state.put(DEP_H, k, {"k": "c", "day": day, "criticality": criticality, "windows": windows})
    d.add(state.peek(DEP_H, k))
    _done(state, h)


def open_instance(state, h, rec, version, via, day):
    p = (rec["deployment_id"], rec["advisory_id"])
    idx = h.nxt.get(p, 0)
    h.nxt[p] = idx + 1
    state.put(EXP_H, _ikey(p[0], p[1], idx), {
        "deployment_id": p[0], "advisory_id": p[1], "ecosystem": rec["ecosystem"], "package": rec["package"],
        "opened_day": rec["opened_day"], "fix_by": rec["fix_by"], "closed_day": None,
        "segments": [[day, version, via]]})
    bisect.insort(h.inst, (p[0], p[1], idx))
    _done(state, h)
    return idx


def update_instance(state, h, dep, adv, idx, day, version, via):
    k = _ikey(dep, adv, idx)
    e = state.get(EXP_H, k)
    seg = e["segments"]
    if seg[-1][0] == day:
        seg.pop()
    if not seg or seg[-1][1:] != [version, via]:
        seg.append([day, version, via])
    state.put(EXP_H, k, e)
    _done(state, h)


def close_instance(state, h, dep, adv, idx, day):
    k = _ikey(dep, adv, idx)
    e = state.get(EXP_H, k)
    e["closed_day"] = day
    state.put(EXP_H, k, e)
    _done(state, h)


# reading ----------------------------------------------------------------------------------------
def parse_as_of(ctx):
    """None when the query has no as_of; else the day, or 422."""
    vals = ctx.query.get("as_of")
    if vals is None:
        return None
    v = vals[0] if len(vals) == 1 else ""
    if len(v) > 4000 or not _DAY.fullmatch(v) or not v.isascii():
        raise bad("as_of must be a day")
    d = int(v)
    if d > ctx.state.day or d < hist(ctx.state).floor:
        raise bad("as_of must be a day from %d to %d" % (hist(ctx.state).floor, ctx.state.day))
    return d


def validate_as_of_only(ctx, params, body):
    parse_as_of(ctx)


def _open(e, as_of):
    return e["opened_day"] <= as_of and (e["closed_day"] is None or as_of < e["closed_day"])


def _segment(e, as_of):
    seg = e["segments"]
    for i in range(len(seg) - 1, 0, -1):
        if seg[i][0] <= as_of:
            return seg[i]
    return seg[0]


def _crit(h, state, dep_id, as_of):
    d = h.deps.get(dep_id)
    if d is None or not d.chg_days:
        return state.peek("deployments", dep_id)["criticality"]
    return d.chg_val[bisect.bisect_right(d.chg_days, as_of) - 1][0]


def list_as_of(state, as_of, only, mine, eco, limit, after):
    h = hist(state)
    inst, n = h.inst, len(h.inst)
    if after:
        i = bisect.bisect_right(inst, (after[0], after[1], _BIG))
    elif only is not None:
        i = bisect.bisect_left(inst, (only,))
    else:
        i = 0
    out = []
    while i < n and len(out) <= limit:
        dep, adv, idx = inst[i]
        i += 1
        if only is not None and dep != only:
            break
        if mine is not None and dep not in mine:
            i = bisect.bisect_right(inst, (dep, "\x7f", _BIG), i)
            continue
        e = state.peek(EXP_H, _ikey(dep, adv, idx))
        if not _open(e, as_of) or (eco is not None and e["ecosystem"] != eco):
            continue
        a = state.peek("advisories", adv)
        _, version, via = _segment(e, as_of)
        out.append({"deployment_id": dep, "advisory_id": adv, "ecosystem": e["ecosystem"], "package": e["package"],
                    "version": version, "via": via, "opened_day": e["opened_day"], "fix_by": e["fix_by"],
                    "exploited": a["exploited_day"] is not None and a["exploited_day"] <= as_of,
                    "overdue": as_of > e["fix_by"]})
    return out[:limit], len(out) > limit


def summary_as_of(state, as_of):
    from . import exposures
    h = hist(state)
    key = (h.ver, state.ver.get("advisories", 0))
    if h.sumkey != key:
        h.sum, h.sumkey = {}, key
    r = h.sum.get(as_of)
    if r is None:
        n = over = expl = risk = 0
        crit = {}
        for dep, adv, idx in h.inst:
            e = state.peek(EXP_H, _ikey(dep, adv, idx))
            if not _open(e, as_of):
                continue
            a = state.peek("advisories", adv)
            c = crit.get(dep)
            if c is None:
                c = crit[dep] = _crit(h, state, dep, as_of)
            n += 1
            over += as_of > e["fix_by"]
            expl += a["exploited_day"] is not None and a["exploited_day"] <= as_of
            risk += exposures.weight(c, a["severity"], a["exploited_day"], e["fix_by"], as_of)
        r = h.sum[as_of] = {"day": as_of, "open_exposures": n, "overdue": over, "exploited_open": expl, "risk": risk}
    return dict(r)


def deployment_as_of(state, rec, as_of):
    h = hist(state)
    d = h.deps.get(rec["deployment_id"])
    crit, windows = rec["criticality"], rec["windows"]
    packages, last = [], None
    if d is not None:
        if d.chg_days:
            crit, windows = d.chg_val[bisect.bisect_right(d.chg_days, as_of) - 1]
        i = bisect.bisect_right(d.scan_days, as_of) - 1
        if i >= 0:
            packages, last = d.scan_pk[i], d.scan_days[i]
    return {"deployment_id": rec["deployment_id"], "team_id": rec["team_id"], "criticality": crit,
            "windows": list(windows), "packages": [dict(p) for p in packages], "last_scan_day": last}


# import -----------------------------------------------------------------------------------------
def seed(snap):
    """A snapshot of the stage-1/2 shapes -> one with a history that starts at the document's day: what the
    deployments run and which exposures are open is known only as of its highest day (the floor)."""
    from . import exposures
    from .store import State
    st = State()
    st.load(snap)
    st.put(META, "floor", {"day": st.day})
    c = exposures.cache(st)
    h = hist(st)
    for dep_id, dep in st.items("deployments"):
        if dep.get("last_scan_day") is not None:
            record_scan(st, dep_id, dep["last_scan_day"], dep["packages"])
    for _, e in sorted(st.items(exposures.COLL)):
        dep = st.peek("deployments", e["deployment_id"])
        via = exposures.via_map(st, c, dep["packages"]).get((e.get("ecosystem", "plain"), e["package"]), [])
        e = dict(e, via=via)
        e["h"] = open_instance(st, h, e, e["version"], via, e["opened_day"])
        st.put(exposures.COLL, exposures.key(e["deployment_id"], e["advisory_id"]), e)
    return st.snapshot()
