"""Stages 3/4: the past, event-sourced in journaled collections, read with `as_of` (and `known`).

  "exp_hist"  key dep\\0adv\\0%08d -> one record per maximal run of an exposure:
              {deployment_id, advisory_id, ecosystem, package, opened_day, closed_day | None,
               segments: [[from_day, version, via], ...], tx_from, tx_to, late_day, tx_day}
              open at the end of day D when opened_day <= D < closed_day; version/via = last segment with
              from_day <= D. tx_from/tx_to are acceptance numbers (seq): a late scan supersedes the rows it
              changes (tx_to = its seq) and writes new ones (tx_from = its seq, late_day = the late scan's day), so `known` can still
              see the old ones. Plain reads use rows with tx_to null.
  "dep_hist"  key dep\\0%08d (arrival number per deployment) -> {"k": "s", day, seq, packages | null (= as the
              scan that arrived before)} for a scan, {"k": "c", day, criticality, windows} for a change.
  "adv_hist"  key advisory -> {"ev": [[day, seq, kind, ranges | null, severity | null]], "ex_seq": n | null}
              kind "p" published, "a" amended, "w" withdrawn; ex_seq = acceptance number of the exploit flag.
  "hist_rise" key %08d -> {day, seq}: the accepted request that raised the highest day to `day`.
  "hist_meta" "floor" (as_of floor of an imported stage-1/2 document), "late_floor" (scans and `known` below
              it are refused after an import), "seq" (the acceptance counter, written by State.snapshot).
`Hist` is a derived index rebuilt when state.epoch changes.
"""
import bisect
import json
import re
from functools import lru_cache

from . import acceptances, versions
from .api import bad

EXP_H, DEP_H, META, ADV_H, RISE = "exp_hist", "dep_hist", "hist_meta", "adv_hist", "hist_rise"
COLL = "exposures"
_DAY = re.compile(r"0|[1-9][0-9]*")
_BIG = 1 << 62


def _ikey(dep, adv, idx):
    return "%s\x00%s\x00%08d" % (dep, adv, idx)


def _days(severity):
    return 7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180


def _weight(crit, sev, ex, over):
    w = crit * sev
    if ex:
        w *= 10
    if over:
        w *= 5
    return w


@lru_cache(maxsize=1 << 18)
def _pver(eco, text):
    return versions.parse(eco, text)


@lru_cache(maxsize=1 << 14)
def _pranges(eco, ranges_json):
    return tuple(r for r in (versions.parse_range_in(eco, x) for x in json.loads(ranges_json)) if r)


class _Dep:
    def __init__(self):
        self.seq = 0                  # arrival counter (dep_hist keys)
        self.last_pk = None
        self.scans, self.scan_days = [], []      # [(day, seq, packages)] sorted by (day, seq)
        self.chg_days, self.chg_val = [], []

    def add(self, rec):
        """Returns the position of a scan in moment order (None for a change)."""
        self.seq += 1
        if rec["k"] == "s":
            pk = rec["packages"] if rec["packages"] is not None else self.last_pk
            self.last_pk = pk
            i = bisect.bisect_right(self.scan_days, rec["day"])
            self.scan_days.insert(i, rec["day"])
            self.scans.insert(i, (rec["day"], rec.get("seq", 0), pk))
            return i
        self.chg_days.append(rec["day"])
        self.chg_val.append((rec["criticality"], rec["windows"]))
        return None


class Hist:
    def __init__(self, state):
        self.epoch = state.epoch
        self.ver = 0
        self.inst, self.nxt, self.deps = [], {}, {}
        self.rec = {}            # row key tuple -> the stored record (kept in step with every write)
        self.pair_rows, self.by_adv = {}, {}
        self.open_now, self.recent_closed = set(), []
        self.txday = {}          # late scan day -> [(seq, pair)] pairs it created or superseded
        for k, e in state.items(EXP_H):
            idx = int(k[-8:])
            t = (e["deployment_id"], e["advisory_id"], idx)
            p = t[:2]
            self.inst.append(t)
            self.rec[t] = e
            self.nxt[p] = max(self.nxt.get(p, 0), idx + 1)
            if p not in self.pair_rows:
                self.by_adv.setdefault(t[1], []).append(p)
            self.pair_rows.setdefault(p, []).append(idx)
            if e.get("tx_to") is not None:
                pass
            elif e["closed_day"] is None:
                self.open_now.add(t)
            else:
                self.recent_closed.append((e["closed_day"], t))
        self.inst.sort()
        for t in self.inst:      # in row order, so each (seq, pair) lands once per late day, in seq order per day
            e = self.rec[t]
            if e.get("late_day") is not None:
                self.tx(e["late_day"], e["tx_from"], t[:2])
            if e.get("tx_to") is not None:
                self.tx(e["tx_day"], e["tx_to"], t[:2])
        for lst in self.txday.values():
            lst.sort()
        self.recent_closed.sort()
        for k, e in sorted(state.items(DEP_H)):
            self.dep(k.split("\x00")[0]).add(e)
        rs = sorted(state.items(RISE))
        self.rise_days = [v["day"] for _, v in rs]
        self.rise_seqs = [v["seq"] for _, v in rs]
        self.flags = sorted((a["ex_seq"], aid) for aid, a in state.items(ADV_H) if a.get("ex_seq") is not None)
        f = state.peek(META, "floor")
        self.floor = f["day"] if f else 0
        f = state.peek(META, "late_floor")
        self.late_floor = f["day"] if f else self.floor
        # per-day summary table valid for days < self.valid; touch() lowers it, _fill() refills a suffix
        self.tab = ([], [], [], [])
        self.valid = 0
        self.ksum, self.ksumkey = {}, None

    def tx(self, day, seq, pair):
        lst = self.txday.setdefault(day, [])
        if not lst or lst[-1] != (seq, pair):
            lst.append((seq, pair))

    def dep(self, dep_id):
        d = self.deps.get(dep_id)
        if d is None:
            d = self.deps[dep_id] = _Dep()
        return d

    def cut(self, known):
        """Acceptance number of the first accepted request with day > known; None when there is none."""
        i = bisect.bisect_right(self.rise_days, known)
        return self.rise_seqs[i] if i < len(self.rise_seqs) else None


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
    """A write that changes days >= `day` is coming: summaries of those days are stale."""
    h = hist(state)
    h.valid = min(h.valid, day)


def late_floor(state):
    return hist(state).late_floor


def note_rise(state, day, seq):
    h = hist(state)
    state.put(RISE, "%08d" % seq, {"day": day, "seq": seq})
    h.rise_days.append(day)
    h.rise_seqs.append(seq)
    h.epoch = state.epoch


# recording --------------------------------------------------------------------------------------
def record_scan(state, dep_id, day, packages, seq):
    """Returns (position among the deployment's scans in moment order, scans after it)."""
    h = hist(state)
    d = h.dep(dep_id)
    same = d.last_pk is not None and d.last_pk == packages
    k = "%s\x00%08d" % (dep_id, d.seq)
    state.put(DEP_H, k, {"k": "s", "day": day, "seq": seq, "packages": None if same else packages})
    pos = d.add(state.peek(DEP_H, k))
    _done(state, h, day)
    return pos, len(d.scans) - pos - 1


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


def record_advisory(state, adv_id, day, kind, ranges=None, severity=None):
    """kind p / a / w. Returns nothing; also sets ex_seq for a flag via record_flag."""
    h = hist(state)
    rec = state.get(ADV_H, adv_id) or {"ev": [], "ex_seq": None}
    rec["ev"].append([day, state.cur_seq, kind, ranges, severity])
    state.put(ADV_H, adv_id, rec)
    _done(state, h, day)


def record_flag(state, adv_id, since):
    h = hist(state)
    rec = state.get(ADV_H, adv_id)
    rec["ex_seq"] = state.cur_seq
    state.put(ADV_H, adv_id, rec)
    h.flags.append((state.cur_seq, adv_id))
    _done(state, h, since)


def _new_row(state, h, dep, adv, eco, pkg, opened, closed, segments, seq, late_day=None):
    p = (dep, adv)
    idx = h.nxt.get(p, 0)
    h.nxt[p] = idx + 1
    t = (dep, adv, idx)
    row = {"deployment_id": dep, "advisory_id": adv, "ecosystem": eco, "package": pkg, "opened_day": opened,
           "closed_day": closed, "segments": segments, "tx_from": seq, "tx_to": None}
    if late_day is not None:
        row["late_day"] = late_day
        h.tx(late_day, seq, p)
    state.put(EXP_H, _ikey(dep, adv, idx), row)
    h.rec[t] = state.peek(EXP_H, _ikey(dep, adv, idx))
    bisect.insort(h.inst, t)
    h.pair_rows.setdefault(p, []).append(idx)
    if idx == 0:
        h.by_adv.setdefault(adv, []).append(p)
    if closed is None:
        h.open_now.add(t)
    else:
        bisect.insort(h.recent_closed, (closed, t))
    return idx


def open_instance(state, h, rec, version, via, day):
    """In-place open of the current run (the request is the latest in moment order)."""
    idx = _new_row(state, h, rec["deployment_id"], rec["advisory_id"], rec["ecosystem"], rec["package"],
                   rec["opened_day"], None, [[day, version, via]], state.cur_seq)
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
    h.rec[(dep, adv, idx)] = state.peek(EXP_H, k)
    _done(state, h, day)


def close_instance(state, h, dep, adv, idx, day):
    k = _ikey(dep, adv, idx)
    e = state.get(EXP_H, k)
    e["closed_day"] = day
    state.put(EXP_H, k, e)
    h.rec[(dep, adv, idx)] = state.peek(EXP_H, k)
    h.open_now.discard((dep, adv, idx))
    bisect.insort(h.recent_closed, (day, (dep, adv, idx)))
    _done(state, h, day)


# late scans -------------------------------------------------------------------------------------
def _runs(state, d, maps, via_of, aid, eco, pkg):
    """Runs of one (deployment, advisory) pair over the whole moment order: [[opened, closed|None, segments]]."""
    ad = state.peek(ADV_H, aid)
    ev = ad["ev"] if ad else []
    scans = d.scans
    i = j = 0
    n, m = len(scans), len(ev)
    published = withdrawn = False
    rs = ()
    cur = None
    key = (eco, pkg)
    runs, op = [], None
    while i < n or j < m:
        if j >= m or (i < n and (scans[i][0], scans[i][1]) < (ev[j][0], ev[j][1])):
            day, cur, is_scan = scans[i][0], i, True
            i += 1
        else:
            e = ev[j]
            j += 1
            day, is_scan = e[0], False
            if e[2] == "p":
                published = True
            elif e[2] == "w":
                withdrawn = True
            if e[3] is not None:
                rs = _pranges(eco, json.dumps(e[3]))
        ver = maps[cur].get(key) if cur is not None else None
        holds = published and not withdrawn and ver is not None and versions.in_any(_pver(eco, ver), rs)
        if holds:
            via = via_of(cur).get(key, [])
            if op is None:
                op = [day, None, [[day, ver, via]]]
            elif is_scan:
                seg = op[2]
                if seg[-1][0] == day:
                    seg.pop()
                if not seg or seg[-1][1:] != [ver, via]:
                    seg.append([day, ver, via])
        elif op is not None:
            op[1] = day
            if op[1] > op[0]:
                runs.append(op)
            op = None
    if op is not None:
        runs.append(op)
    return runs


def late_scan(state, dep_id, pos, seq):
    """A scan was inserted at `pos` of the deployment's scans although later requests exist: rebuild the pairs
    whose run set can have changed (packages whose version text or via differ from the scan before it)."""
    from . import exposures
    h = hist(state)
    d = h.deps[dep_id]
    c = exposures.cache(state)
    day = d.scans[pos][0]
    pk_new = d.scans[pos][2]
    pk_prev = d.scans[pos - 1][2] if pos else []

    def sig(pk):
        vm = exposures.via_map(state, c, pk)
        return {(p.get("ecosystem", "plain"), p["package"]): (p["version"], tuple(vm.get((p.get("ecosystem", "plain"), p["package"]), ())))
                for p in pk}
    sn, sp = sig(pk_new), sig(pk_prev)
    diff = {k for k in set(sn) | set(sp) if sn.get(k) != sp.get(k)}
    if not diff:
        return
    cands = []
    for aid, adv in state.items("advisories"):
        if (adv.get("ecosystem", "plain"), adv["package"]) in diff:
            cands.append((aid, adv.get("ecosystem", "plain"), adv["package"]))
    if not cands:
        return
    maps = [{(p.get("ecosystem", "plain"), p["package"]): p["version"] for p in pk} for _, _, pk in d.scans]
    vias = {}

    def via_of(i):
        v = vias.get(i)
        if v is None:
            v = vias[i] = exposures.via_map(state, c, d.scans[i][2])
        return v
    for aid, eco, pkg in cands:
        runs = _runs(state, d, maps, via_of, aid, eco, pkg)
        p = (dep_id, aid)
        cur = []
        for idx in h.pair_rows.get(p, ()):
            r = h.rec[(dep_id, aid, idx)]
            if r.get("tx_to") is None:
                cur.append((idx, r))
        old = sorted([r["opened_day"], r["closed_day"], r["segments"]] for _, r in cur)
        if old == sorted(runs):
            continue
        for idx, r in cur:
            state.put(EXP_H, _ikey(dep_id, aid, idx), dict(r, tx_to=seq, tx_day=day))
            h.rec[(dep_id, aid, idx)] = state.peek(EXP_H, _ikey(dep_id, aid, idx))
            t = (dep_id, aid, idx)
            h.open_now.discard(t)
            h.tx(day, seq, (dep_id, aid))
        live_idx = None
        for o, cl, segs in runs:
            live_idx = _new_row(state, h, dep_id, aid, eco, pkg, o, cl, segs, seq, day)
        live = state.peek(COLL, exposures.key(dep_id, aid))
        if runs and runs[-1][1] is None:
            o, _, segs = runs[-1]
            want = {"deployment_id": dep_id, "advisory_id": aid, "ecosystem": eco, "package": pkg,
                    "version": segs[-1][1], "via": segs[-1][2], "opened_day": o, "h": live_idx}
            if live is None:
                c.add(dep_id, aid)
            if live is None or any(live.get(k) != v for k, v in want.items()):
                state.put(COLL, exposures.key(dep_id, aid), want)
        elif live is not None:
            state.delete(COLL, exposures.key(dep_id, aid))
            c.remove(dep_id, aid)
        c.dirty.add(dep_id)
    _done(state, h, day)


# reading ----------------------------------------------------------------------------------------
def _day_param(v):
    if len(v) > 4000 or not _DAY.fullmatch(v) or not v.isascii():
        return None
    return int(v)


def parse_as_of(ctx):
    """None when the query has no as_of; else the day, or 422."""
    vals = ctx.query.get("as_of")
    if vals is None:
        return None
    d = _day_param(vals[0]) if len(vals) == 1 else None
    h = hist(ctx.state)
    if d is None or d > ctx.state.day or d < h.floor:
        raise bad("as_of must be a day from %d to %d" % (h.floor, ctx.state.day))
    return d


def parse_known(ctx, as_of):
    """(known, cut): cut is the acceptance number from which requests are ignored, None when all count."""
    vals = ctx.query.get("known")
    if vals is None:
        return None, None
    h = hist(ctx.state)
    k = _day_param(vals[0]) if len(vals) == 1 and as_of is not None else None
    if k is None or k < as_of or k > ctx.state.day or k < h.late_floor:
        raise bad("known must be a day from as_of to the highest day")
    return k, h.cut(k)


def validate_read(ctx, params, body):
    parse_known(ctx, parse_as_of(ctx))


def validate_as_of_only(ctx, params, body):
    parse_as_of(ctx)


def _vis(e, cut):
    if cut is None:
        return e.get("tx_to") is None
    return e.get("tx_from", 0) < cut and (e.get("tx_to") is None or e["tx_to"] >= cut)


def _open(e, as_of):
    return e["opened_day"] <= as_of and (e["closed_day"] is None or as_of < e["closed_day"])


def _segment(e, as_of):
    seg = e["segments"]
    for i in range(len(seg) - 1, 0, -1):
        if seg[i][0] <= as_of:
            return seg[i]
    return seg[0]


def _sev_at(state, adv_id, day):
    ad = state.peek(ADV_H, adv_id)
    if ad:
        for e in reversed(ad["ev"]):
            if e[0] <= day and e[4] is not None:
                return e[4]
        if ad["ev"]:
            return ad["ev"][0][4] or 0
    return state.peek("advisories", adv_id)["severity"]


def _crit(h, state, dep_id, as_of):
    d = h.deps.get(dep_id)
    if d is None or not d.chg_days:
        return state.peek("deployments", dep_id)["criticality"]
    return d.chg_val[bisect.bisect_right(d.chg_days, as_of) - 1][0]


def _exploited(state, adv_id, day, cut):
    a = state.peek("advisories", adv_id)
    x = a["exploited_day"]
    if x is None or x > day:
        return False
    if cut is not None:
        ad = state.peek(ADV_H, adv_id)
        if ad and ad.get("ex_seq") is not None and ad["ex_seq"] >= cut:
            return False
    return True


def _point(state, h, e, dep, adv, x, cut):
    """(open, overdue, exploited, weight) of one visible row on day x."""
    sev = _sev_at(state, adv, x)
    fb = e["opened_day"] + _days(sev)
    acc = acceptances.accepted_until(state, dep, adv, x) is not None
    over = x > fb and not acc
    ex = _exploited(state, adv, x, cut)
    w = 0 if acc else _weight(_crit(h, state, dep, x), sev, ex, x > fb)
    return over, ex, w


def list_as_of(state, as_of, only, mine, eco, limit, after, cut=None):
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
        e = h.rec[(dep, adv, idx)]
        if not _open(e, as_of) or not _vis(e, cut) or (eco is not None and e["ecosystem"] != eco):
            continue
        _, version, via = _segment(e, as_of)
        sev = _sev_at(state, adv, as_of)
        fb = e["opened_day"] + _days(sev)
        acc = acceptances.accepted_until(state, dep, adv, as_of)
        out.append({"deployment_id": dep, "advisory_id": adv, "ecosystem": e["ecosystem"], "package": e["package"],
                    "version": version, "via": via, "opened_day": e["opened_day"], "fix_by": fb,
                    "exploited": _exploited(state, adv, as_of, cut),
                    "overdue": as_of > fb and acc is None, "accepted_until": acc})
    return out[:limit], len(out) > limit


def _cuts(state, h, e, dep, adv, a, b):
    cuts = {a, b}
    ad = state.peek(ADV_H, adv)
    sevs = set()
    for ev in (ad["ev"] if ad else ()):
        if a < ev[0] < b:
            cuts.add(ev[0])
        if ev[4] is not None:
            sevs.add(ev[4])
    if not sevs:
        sevs.add(state.peek("advisories", adv)["severity"])
    for s in sevs:
        x = e["opened_day"] + _days(s) + 1
        if a < x < b:
            cuts.add(x)
    exd = state.peek("advisories", adv)["exploited_day"]
    if exd is not None and a < exd < b:
        cuts.add(exd)
    d = h.deps.get(dep)
    if d is not None and d.chg_days:
        cd = d.chg_days
        cuts.update(cd[bisect.bisect_right(cd, a):bisect.bisect_left(cd, b)])
    for f0, u0 in acceptances.intervals(state, dep, adv):
        cuts.update(x for x in (f0, u0 + 1) if a < x < b)
    return sorted(cuts)


def _fill(state, h, lo, hi):
    """Recompute table days lo..hi (inclusive) from the current rows that can be open on them."""
    if lo == 0:
        todo = h.inst
    else:
        i = bisect.bisect_right(h.recent_closed, (lo, ("\U0010ffff",)))
        todo = list(h.open_now) + [t for _, t in h.recent_closed[i:]]
    size = hi + 2
    dn, do, de, dr = [0] * size, [0] * size, [0] * size, [0] * size
    for t in todo:
        e = h.rec[t]
        if e.get("tx_to") is not None:
            continue
        a, b = max(e["opened_day"], lo), hi + 1 if e["closed_day"] is None else min(e["closed_day"], hi + 1)
        if a >= b:
            continue
        pts = _cuts(state, h, e, t[0], t[1], a, b)
        for x, y in zip(pts, pts[1:]):
            over, ex, w = _point(state, h, e, t[0], t[1], x, None)
            dn[x] += 1
            dn[y] -= 1
            if over:
                do[x] += 1
                do[y] -= 1
            if ex:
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


def summary_as_of(state, as_of, cut=None, known=None):
    h = hist(state)
    if as_of >= h.valid:
        _fill(state, h, h.valid, state.day)
    t = h.tab
    tot = [t[0][as_of], t[1][as_of], t[2][as_of], t[3][as_of]]
    if cut is not None:
        key = (h.ver, state.ver.get("advisories", 0), state.ver.get("acceptances", 0))
        if h.ksumkey != key:
            h.ksum, h.ksumkey = {}, key
        delta = h.ksum.get((as_of, cut))
        if delta is None:
            delta = h.ksum[(as_of, cut)] = _delta(state, h, as_of, cut, known)
        tot = [a + b for a, b in zip(tot, delta)]
    return {"day": as_of, "open_exposures": tot[0], "overdue": tot[1], "exploited_open": tot[2], "risk": tot[3]}


def _delta(state, h, as_of, cut, known):
    """known - plain for the pairs whose rows' visibility or exploited flag differ."""
    pairs = set()
    # a late scan accepted after the cut has a day within 14 of the highest day then, i.e. above known - 14;
    # one dated after as_of changes nothing at as_of except through the pair's other rows (all rows of a pair
    # are looked at below)
    txday = h.txday
    for day in range(max(0, known - 14), as_of + 1):
        lst = txday.get(day)
        if lst:
            i = bisect.bisect_left(lst, (cut,))
            if i < len(lst):
                pairs.update([p for _, p in lst[i:]])
    flagged = set()
    for _, aid in h.flags[bisect.bisect_left(h.flags, (cut,)):]:
        x = state.peek("advisories", aid)["exploited_day"]
        if x is not None and x <= as_of:
            flagged.add(aid)
            pairs.update(h.by_adv.get(aid, ()))
    rec, pair_rows = h.rec, h.pair_rows
    out = [0, 0, 0, 0]
    for pair in pairs:
        kv, pv = [], []
        for i in pair_rows[pair]:
            e = rec[pair + (i,)]
            if e["opened_day"] <= as_of and (e["closed_day"] is None or as_of < e["closed_day"]):
                tt = e.get("tx_to")
                if tt is None:
                    pv.append(e)
                    if e.get("tx_from", 0) < cut:
                        kv.append(e)
                elif e.get("tx_from", 0) < cut <= tt:
                    kv.append(e)
        if pair[1] not in flagged and (len(kv) == len(pv) and (not kv or kv == pv or (
                len(kv) == 1 and kv[0]["opened_day"] == pv[0]["opened_day"]))):
            continue          # the same exposure on both sides: same weight, nothing to correct
        for sign, c, vs in ((-1, None, pv), (1, cut, kv)):
            for e in vs:
                over, ex, w = _point(state, h, e, pair[0], pair[1], as_of, c)
                out[0] += sign
                out[1] += sign * over
                out[2] += sign * ex
                out[3] += sign * w
    return out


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
            packages, last = d.scans[i][2], d.scans[i][0]
    return {"deployment_id": rec["deployment_id"], "team_id": rec["team_id"], "criticality": crit,
            "windows": list(windows), "packages": [dict(p) for p in packages], "last_scan_day": last}


# import -----------------------------------------------------------------------------------------
def upgrade(snap):
    """Any older snapshot -> this stage's shapes. Stage 1/2 documents (no "hist_meta") get a history that starts
    at the document's day (floor); stage-3 documents keep theirs. Advisories gain their timeline and
    amended_day / withdrawn_day; scans and `known` below the document's day are refused (late_floor)."""
    from . import exposures
    from .store import State
    st = State()
    st.load(snap)
    stage3 = "hist_meta" in st.data
    st.put(META, "late_floor", {"day": st.day})
    if not stage3:
        st.put(META, "floor", {"day": st.day})
    for aid, adv in st.items("advisories"):
        if "amended_day" not in adv:
            st.put("advisories", aid, dict(adv, amended_day=None, withdrawn_day=None))
        if not st.has(ADV_H, aid):
            st.put(ADV_H, aid, {"ev": [[adv["published_day"], 0, "p", adv["ranges"], adv["severity"]]], "ex_seq": None})
    if not stage3:
        c = exposures.cache(st)
        h = hist(st)
        for dep_id, dep in st.items("deployments"):
            if dep.get("last_scan_day") is not None:
                record_scan(st, dep_id, dep["last_scan_day"], dep["packages"], 0)
        for _, e in sorted(st.items(COLL)):
            dep = st.peek("deployments", e["deployment_id"])
            via = exposures.via_map(st, c, dep["packages"]).get((e.get("ecosystem", "plain"), e["package"]), [])
            e = dict(e, via=via)
            e["h"] = open_instance(st, h, e, e["version"], via, e["opened_day"])
            st.put(COLL, exposures.key(e["deployment_id"], e["advisory_id"]), e)
    return st.snapshot()
