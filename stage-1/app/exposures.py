"""W3: exposures (spec section 9), GET /exposures and GET /summary (section 11).

Collection "exposures": key dep + "\\x00" + adv -> {deployment_id, advisory_id, package, version,
opened_day, fix_by}. `exploited` and `overdue` are derived when read. Inputs (written by W2):
"deployments" (packages [{package, version}], criticality), "advisories" (package, ranges,
severity, exploited_day).
"""
import re

from . import versions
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


def on_change(state, day):
    """Bring "exposures" in line with advisories and what deployments run. Pairs still holding keep
    opened_day/fix_by (version follows the deployment); new pairs open at `day`; pairs that stopped
    holding are removed. Only changed records are written (journal stays small)."""
    by_pkg = {}
    for aid, adv in state.items("advisories"):
        rs = [versions.parse_range(r) for r in adv["ranges"]]
        by_pkg.setdefault(adv["package"], []).append((aid, adv["severity"], [r for r in rs if r]))
    existing = {k: v for k, v in state.items(COLL)}
    holding = set()
    for dep_id, dep in state.items("deployments"):
        for p in dep.get("packages") or ():
            cands = by_pkg.get(p["package"])
            if not cands:
                continue
            ver = versions.parse(p["version"])
            for aid, sev, rs in cands:
                if not versions.in_any(ver, rs):
                    continue
                k = key(dep_id, aid)
                holding.add(k)
                old = existing.get(k)
                if old is None:
                    state.put(COLL, k, {"deployment_id": dep_id, "advisory_id": aid,
                                        "package": p["package"], "version": p["version"],
                                        "opened_day": day, "fix_by": fix_by(day, sev)})
                elif old["version"] != p["version"] or old["package"] != p["package"]:
                    state.put(COLL, k, dict(old, package=p["package"], version=p["version"]))
    for k in existing:
        if k not in holding:
            state.delete(COLL, k)


def _view(state, e, today):
    adv = state.peek("advisories", e["advisory_id"])
    return {"deployment_id": e["deployment_id"], "advisory_id": e["advisory_id"],
            "package": e["package"], "version": e["version"], "opened_day": e["opened_day"],
            "fix_by": e["fix_by"], "exploited": adv["exploited_day"] is not None,
            "overdue": today > e["fix_by"]}


_PARAMS = {"deployment_id", "limit", "after"}


def validate_list(ctx, params, body):
    q = ctx.query
    for name, vals in q.items():
        if name not in _PARAMS or len(vals) != 1:
            raise bad("bad query parameter %s" % name)
    if "limit" in q:
        v = q["limit"][0]
        if not re.fullmatch(r"[0-9]{1,6}", v) or not 1 <= int(v) <= 500:
            raise bad("limit must be an integer from 1 to 500")
    if "after" in q:
        parts = q["after"][0].split("/")
        if len(parts) != 2 or not all(_ID.fullmatch(x) for x in parts):
            raise bad("after must be <deployment_id>/<advisory_id>")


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
    mine = None
    if caller.role == "team":
        mine = {k for k, d in st.items("deployments") if d["team_id"] == caller.team_id}
    rows = []
    for _, e in st.items(COLL):
        dep = e["deployment_id"]
        if only is not None and dep != only:
            continue
        if mine is not None and dep not in mine:
            continue
        k = (dep, e["advisory_id"])
        if after is not None and k <= after:
            continue
        rows.append((k, e))
    rows.sort(key=lambda r: r[0])
    page = rows[:limit]
    return 200, {"exposures": [_view(st, e, st.day) for _, e in page], "has_more": len(rows) > limit}


def get_summary(ctx, caller, params, body):
    st, today = ctx.state, ctx.state.day
    n = over = expl = risk = 0
    for _, e in st.items(COLL):
        adv = st.peek("advisories", e["advisory_id"])
        crit = st.peek("deployments", e["deployment_id"])["criticality"]
        n += 1
        over += today > e["fix_by"]
        expl += adv["exploited_day"] is not None
        risk += weight(crit, adv["severity"], adv["exploited_day"], e["fix_by"], today)
    return 200, {"day": today, "open_exposures": n, "overdue": over, "exploited_open": expl, "risk": risk}
