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

from . import acceptances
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
        # per-day summary table, valid for days < self.valid (writes happen on days >= the highest day, so
        # the past never changes; touch() lowers `valid`); open_now / recent_closed bound the recompute work
        self.tab = ([], [], [], [])
        self.valid = 0
        self.open_now, self.recent_closed = set(), []
        for t in self.inst:
            e = state.peek(EXP_H, _ikey(*t))
            if e["closed_day"] is None:
                self.open_now.add(t)
        for t, c in sorted(((t, state.peek(EXP_H, _ikey(*t))["closed_day"]) for t in self.inst
                            if t not in self.open_now), key=lambda x: x[1]):
            self.recent_closed.append((c, t))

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


def _done(state, h, day):
    h.ver += 1
    h.valid = min(h.valid, day)
    h.epoch = state.epoch


def touch(state, day):
    """A write on `day` is coming: summaries of that day and later are stale."""
    h = hist(state)
    h.valid = min(h.valid, day)


# recording --------------------------------------------------------------------------------------
def record_scan(state, dep_id, day, packages):
    h = hist(state)
    d = h.dep(dep_id)
    same = bool(d.scan_pk) and d.scan_pk[-1] == packages
    k = "%s\x00%08d" % (dep_id, d.seq)
    state.put(DEP_H, k, {"k": "s", "day": day, "packages": None if same else packages})
    d.add(state.peek(DEP_H, k))
    _done(state, h, day)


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
    _done(state, h, day)


def open_instance(state, h, rec, version, via, day):
    p = (rec["deployment_id"], rec["advisory_id"])
    idx = h.nxt.get(p, 0)
    h.nxt[p] = idx + 1
    state.put(EXP_H, _ikey(p[0], p[1], idx), {
        "deployment_id": p[0], "advisory_id": p[1], "ecosystem": rec["ecosystem"], "package": rec["package"],
        "opened_day": rec["opened_day"], "fix_by": rec["fix_by"], "closed_day": None,
        "segments": [[day, version, via]]})
    bisect.insort(h.inst, (p[0], p[1], idx))
    h.open_now.add((p[0], p[1], idx))
    _done(state, h, day)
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
    _done(state, h, day)


def close_instance(state, h, dep, adv, idx, day):
    k = _ikey(dep, adv, idx)
    e = state.get(EXP_H, k)
    e["closed_day"] = day
    state.put(EXP_H, k, e)
    h.open_now.discard((dep, adv, idx))
    h.recent_closed.append((day, (dep, adv, idx)))
    _done(state, h, day)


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
        acc = acceptances.accepted_until(state, dep, adv, as_of)
        out.append({"deployment_id": dep, "advisory_id": adv, "ecosystem": e["ecosystem"], "package": e["package"],
                    "version": version, "via": via, "opened_day": e["opened_day"], "fix_by": e["fix_by"],
                    "exploited": a["exploited_day"] is not None and a["exploited_day"] <= as_of,
                    "overdue": as_of > e["fix_by"] and acc is None, "accepted_until": acc})
    return out[:limit], len(out) > limit


def _fill(state, h, lo, hi):
    """Recompute table days lo..hi (inclusive) from the instances that can be open on them."""
    if lo == 0:
        todo = h.inst
    else:
        i = bisect.bisect_right(h.recent_closed, (lo, ("\U0010ffff",)))
        todo = list(h.open_now) + [t for _, t in h.recent_closed[i:]]
    size = hi + 2
    dn, do, de, dr = [0] * size, [0] * size, [0] * size, [0] * size
    for t in todo:
        e = state.peek(EXP_H, _ikey(*t))
        a, b = max(e["opened_day"], lo), hi + 1 if e["closed_day"] is None else min(e["closed_day"], hi + 1)
        if a >= b:
            continue
        adv = state.peek("advisories", t[1])
        sev, ex, fb = adv["severity"], adv["exploited_day"], e["fix_by"]
        d = h.deps.get(t[0])
        cd = d.chg_days if d is not None else ()
        cuts = {a, b}
        for x in (fb + 1, ex):
            if x is not None and a < x < b:
                cuts.add(x)
        if cd:
            cuts.update(cd[bisect.bisect_right(cd, a):bisect.bisect_left(cd, b)])
        ivs = acceptances.intervals(state, t[0], t[1])
        for f0, u0 in ivs:
            cuts.update(x for x in (f0, u0 + 1) if a < x < b)
        pts = sorted(cuts)
        live = state.peek("deployments", t[0])["criticality"] if not cd else None
        for x, y in zip(pts, pts[1:]):
            crit = live if live is not None else d.chg_val[bisect.bisect_right(cd, x) - 1][0]
            w = crit * sev
            if ex is not None and ex <= x:
                w *= 10
            if x > fb:
                w *= 5
            acc = any(f0 <= x <= u0 for f0, u0 in ivs)
            if acc:
                w = 0
            dn[x] += 1
            dn[y] -= 1
            if x > fb and not acc:
                do[x] += 1
                do[y] -= 1
            if ex is not None and ex <= x:
                de[x] += 1
                de[y] -= 1
            dr[x] += w
            dr[y] -= w
    for col in h.tab:
        del col[lo:]
    run = [0, 0, 0, 0]
    for day in range(lo, hi + 1):
        for k, dd in enumerate((dn, do, de, dr)):
            run[k] += dd[day]
            h.tab[k].append(run[k])
    h.valid = hi + 1


def summary_as_of(state, as_of):
    h = hist(state)
    if as_of >= h.valid:
        _fill(state, h, h.valid, state.day)
    t = h.tab
    return {"day": as_of, "open_exposures": t[0][as_of], "overdue": t[1][as_of], "exploited_open": t[2][as_of],
            "risk": t[3][as_of]}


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
