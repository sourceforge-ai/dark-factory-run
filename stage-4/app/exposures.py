"""W3: exposures (spec section 9), GET /exposures and GET /summary (section 11).

Collection "exposures": key dep + "\\x00" + adv -> {deployment_id, advisory_id, package, version,
opened_day, fix_by}. `exploited` and `overdue` are derived when read. Inputs (written by W2):
"deployments" (packages [{package, version}], criticality), "advisories" (package, ranges,
severity, exploited_day).
"""
import bisect
import re

from . import acceptances, history, versions
from .api import ApiError, bad, not_found

COLL = "exposures"
_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def key(dep, adv):
    return dep + "\x00" + adv


def fix_by(opened_day, severity):
    if severity >= 90:
        return opened_day + 7
    if severity >= 70:
        return opened_day + 30
    if severity >= 40:
        return opened_day + 90
    return opened_day + 180


def weight(criticality, severity, exploited_day, fix_by_day, day):
    w = criticality * severity
    if exploited_day is not None and exploited_day <= day:
        w *= 10
    if day > fix_by_day:
        w *= 5
    return w


class _Cache:
    """Derived, rebuildable index over the "exposures" collection (never journaled).
    keys: sorted [(deployment_id, advisory_id)]; by_dep: dep -> {advisory_id}; contrib: dep ->
    (open, overdue, exploited, risk) on contrib_day; dirty: deps whose contribution is stale."""

    def __init__(self, state):
        self.epoch = state.epoch
        self.keys = []
        self.by_dep = {}
        for _, e in state.items(COLL):
            self.by_dep.setdefault(e["deployment_id"], set()).add(e["advisory_id"])
            self.keys.append((e["deployment_id"], e["advisory_id"]))
        self.keys.sort()
        self.parsed = {}      # advisory_id -> parsed ranges (keys in the advisory's ecosystem)
        self.adv_eco = {}     # advisory_id -> ecosystem
        self.by_pkg = {}      # package -> [(advisory_id, severity, parsed ranges)]
        self.adv_ver = None
        self.contrib = {}
        self.contrib_day = None
        self.dirty = set(self.by_dep)
        self.sum_adv_ver = None
        self.req = {}         # (ecosystem, package, version text) -> names the running release requires

    def add(self, dep, adv):
        self.by_dep.setdefault(dep, set()).add(adv)
        bisect.insort(self.keys, (dep, adv))
        self.dirty.add(dep)

    def remove(self, dep, adv):
        s = self.by_dep.get(dep)
        if s is not None:
            s.discard(adv)
            if not s:
                del self.by_dep[dep]
        i = bisect.bisect_left(self.keys, (dep, adv))
        if i < len(self.keys) and self.keys[i] == (dep, adv):
            del self.keys[i]
        self.dirty.add(dep)


def cache(state):
    c = getattr(state, "xc", None)
    if c is None or c.epoch != state.epoch:
        c = state.xc = _Cache(state)
    av = state.ver.get("advisories", 0)
    if c.adv_ver != av:
        by_pkg = {}
        for aid, adv in state.items("advisories"):
            if adv.get("withdrawn_day") is not None:
                c.parsed.pop(aid, None)
                continue
            eco = adv.get("ecosystem", "plain")
            p = c.parsed.get(aid)
            if p is None:
                p = c.parsed[aid] = [r for r in (versions.parse_range_in(eco, x) for x in adv["ranges"]) if r]
            by_pkg.setdefault((eco, adv["package"]), []).append((aid, adv["severity"], p))
            c.adv_eco[aid] = eco
        c.by_pkg, c.adv_ver = by_pkg, av
    return c


def _requires(state, c, eco, pkg, text):
    k = (eco, pkg, text)
    r = c.req.get(k)
    if r is None:
        from . import catalog
        r = c.req[k] = tuple(q["package"] for q in catalog.requires_of(state, eco, pkg, text))
    return r


def via_map(state, c, packages):
    """{(ecosystem, package): [top-level package names reaching it]} for what a deployment runs: edges are the
    requirements of the running releases between run packages of one ecosystem, followed whether or not their
    range holds; top-level = required by no other run package; a top-level reaches itself."""
    nodes = {(p.get("ecosystem", "plain"), p["package"]): p["version"] for p in packages}
    edges, has_in = {}, set()
    for n, text in nodes.items():
        out = [(n[0], r) for r in _requires(state, c, n[0], n[1], text) if (n[0], r) in nodes]
        edges[n] = out
        has_in.update(out)
    reach = {}
    for top in nodes:
        if top in has_in:
            continue
        seen, todo = {top}, [top]
        while todo:
            for m in edges[todo.pop()]:
                if m not in seen:
                    seen.add(m)
                    todo.append(m)
        for m in seen:
            reach.setdefault(m, []).append(top[1])
    for v in reach.values():
        v.sort()
    return reach


def _sync_deployment(state, c, dep_id, day):
    h = history.hist(state)
    dep = state.peek("deployments", dep_id)
    want = {}
    for p in (dep.get("packages") or ()) if dep else ():
        eco = p.get("ecosystem", "plain")
        cands = c.by_pkg.get((eco, p["package"]))
        if cands:
            ver = versions.parse(eco, p["version"])
            for aid, sev, rs in cands:
                if versions.in_any(ver, rs):
                    want[aid] = (p, sev)
    have = set(c.by_dep.get(dep_id, ()))
    for aid in have - want.keys():
        old = state.peek(COLL, key(dep_id, aid))
        history.close_instance(state, h, dep_id, aid, old["h"], day)
        state.delete(COLL, key(dep_id, aid))
        c.remove(dep_id, aid)
    vm = via_map(state, c, dep["packages"]) if want else None
    for aid, (p, sev) in want.items():
        k = key(dep_id, aid)
        old = state.peek(COLL, k) if aid in have else None
        eco = p.get("ecosystem", "plain")
        via = vm.get((eco, p["package"]), [])
        if old is None:
            rec = {"deployment_id": dep_id, "advisory_id": aid, "ecosystem": eco, "package": p["package"],
                   "version": p["version"], "opened_day": day, "via": via}
            rec["h"] = history.open_instance(state, h, rec, p["version"], via, day)
            state.put(COLL, k, rec)
            c.add(dep_id, aid)
        elif old["version"] != p["version"] or old.get("via") != via:
            history.update_instance(state, h, dep_id, aid, old["h"], day, p["version"], via)
            state.put(COLL, k, dict(old, version=p["version"], via=via))
    c.dirty.add(dep_id)


def on_change(state, day, deployment_id=None, advisory_id=None):
    """Bring "exposures" in line with advisories and what deployments run. Pairs still holding keep
    opened_day/fix_by (version follows the deployment); new pairs open at `day`; pairs that stopped
    holding are removed. Only changed records are written. Scope: one deployment (scan, change),
    one advisory (publication, exploited) or everything (no argument)."""
    history.touch(state, day)
    c = cache(state)
    if advisory_id is not None:
        c.parsed.pop(advisory_id, None)
        c.adv_ver = None          # ranges or withdrawal may have changed: rebuild by_pkg
        c = cache(state)
    if deployment_id is not None:
        _sync_deployment(state, c, deployment_id, day)
    elif advisory_id is not None:
        adv = state.peek("advisories", advisory_id)
        for dep_id, dep in state.items("deployments"):
            eco = adv.get("ecosystem", "plain")
            if any(p["package"] == adv["package"] and p.get("ecosystem", "plain") == eco
                   for p in dep.get("packages") or ()):
                _sync_deployment(state, c, dep_id, day)
    else:
        for dep_id in state.keys("deployments"):
            _sync_deployment(state, c, dep_id, day)
    c.epoch = state.epoch      # our own writes keep the index current


def _view(state, e, today):
    adv = state.peek("advisories", e["advisory_id"])
    acc = acceptances.accepted_until(state, e["deployment_id"], e["advisory_id"], today)
    fb = fix_by(e["opened_day"], adv["severity"])
    return {"deployment_id": e["deployment_id"], "advisory_id": e["advisory_id"],
            "ecosystem": e.get("ecosystem", "plain"), "package": e["package"], "version": e["version"],
            "via": e.get("via", []), "opened_day": e["opened_day"],
            "fix_by": fb, "exploited": adv["exploited_day"] is not None,
            "overdue": today > fb and acc is None, "accepted_until": acc}


_PARAMS = {"deployment_id", "limit", "after", "ecosystem", "as_of", "known"}


def validate_list(ctx, params, body):
    q = ctx.query
    for name, vals in q.items():
        if name not in _PARAMS or len(vals) != 1:
            raise bad("bad query parameter %s" % name)
    if "ecosystem" in q and q["ecosystem"][0] not in versions.ECOSYSTEMS:
        raise bad("ecosystem must be one of plain, wren, heron, crane")
    if "limit" in q:
        v = q["limit"][0]
        if not re.fullmatch(r"[0-9]{1,6}", v) or not 1 <= int(v) <= 500:
            raise bad("limit must be an integer from 1 to 500")
    if "after" in q:
        parts = q["after"][0].split("/")
        if len(parts) != 2 or not all(_ID.fullmatch(x) for x in parts):
            raise bad("after must be <deployment_id>/<advisory_id>")
    history.validate_read(ctx, params, body)


def get_list(ctx, caller, params, body):
    st, q = ctx.state, ctx.query
    only = None
    if "deployment_id" in q:
        only = q["deployment_id"][0]
        d = st.peek("deployments", only)
        if d is None or (caller.role == "team" and d["team_id"] != caller.team_id):
            raise not_found("unknown deployment")
    limit = int(q["limit"][0]) if "limit" in q else 100
    after = tuple(q["after"][0].split("/")) if "after" in q else None
    c = cache(st)
    eco = q["ecosystem"][0] if "ecosystem" in q else None
    as_of = history.parse_as_of(ctx)
    if as_of is not None:
        _, cut = history.parse_known(ctx, as_of)
        mine = None
        if caller.role == "team":
            mine = {k for k, d in st.items("deployments") if d["team_id"] == caller.team_id}
        page, more = history.list_as_of(st, as_of, only, mine, eco, limit, after, cut)
        return 200, {"exposures": page, "has_more": more}
    if only is not None:
        keys = sorted((only, a) for a in c.by_dep.get(only, ()) if eco is None or c.adv_eco[a] == eco)
        i = bisect.bisect_right(keys, after) if after else 0
        sel = keys[i:i + limit + 1]
    else:
        mine = None
        if caller.role == "team":
            mine = {k for k, d in st.items("deployments") if d["team_id"] == caller.team_id}
        i = bisect.bisect_right(c.keys, after) if after else 0
        sel = []
        keys = c.keys
        n = len(keys)
        while i < n and len(sel) <= limit:
            k = keys[i]
            if (mine is None or k[0] in mine) and (eco is None or c.adv_eco[k[1]] == eco):
                sel.append(k)
            i += 1
    page = sel[:limit]
    return 200, {"exposures": [_view(st, st.peek(COLL, key(*k)), st.day) for k in page],
                 "has_more": len(sel) > limit}


def open_views(state):
    return [_view(state, e, state.day) for _, e in state.items(COLL)]


def get_summary(ctx, caller, params, body):
    st, today = ctx.state, ctx.state.day
    as_of = history.parse_as_of(ctx)
    if as_of is not None:
        known, cut = history.parse_known(ctx, as_of)
        return 200, history.summary_as_of(st, as_of, cut, known)
    c = cache(st)
    if c.contrib_day != today or c.sum_adv_ver != c.adv_ver:
        c.dirty = set(c.by_dep) | set(c.contrib)
        c.contrib_day, c.sum_adv_ver = today, c.adv_ver
    for dep_id in c.dirty:
        ids = c.by_dep.get(dep_id)
        if not ids:
            c.contrib.pop(dep_id, None)
            continue
        crit = st.peek("deployments", dep_id)["criticality"]
        n = over = expl = risk = 0
        for aid in ids:
            e = st.peek(COLL, key(dep_id, aid))
            adv = st.peek("advisories", aid)
            n += 1
            expl += adv["exploited_day"] is not None
            if acceptances.accepted_until(st, dep_id, aid, today) is None:      # accepted: not overdue, weight 0
                fb = fix_by(e["opened_day"], adv["severity"])
                over += today > fb
                risk += weight(crit, adv["severity"], adv["exploited_day"], fb, today)
        c.contrib[dep_id] = (n, over, expl, risk)
    c.dirty = set()
    tot = [sum(v[i] for v in c.contrib.values()) for i in range(4)]
    return 200, {"day": today, "open_exposures": tot[0], "overdue": tot[1],
                 "exploited_open": tot[2], "risk": tot[3]}
