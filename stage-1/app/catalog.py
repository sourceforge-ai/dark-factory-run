"""W2: releases, advisories, scans, deployments, changes (spec sections 3, 6, 7, 8).

State: collection "releases" {package: {version: day}}, "advisories" {id: advisory object},
"deployments" {id: {deployment_id, team_id, criticality, windows, packages, last_scan_day}}.
"""
from . import exposures, versions
from .api import bad, conflict, fields, is_day, is_int, int_in, not_found

_pkg = versions.valid_package
_id = versions.valid_id
_ver = lambda v: versions.parse(v) is not None


def _windows(w):
    return (isinstance(w, list) and len(w) > 0 and all(is_int(x) and 0 <= x <= 6 for x in w)
            and len(set(w)) == len(w))


# releases ---------------------------------------------------------------------
def validate_release(ctx, params, body):
    fields(body, {"package": _pkg, "version": _ver, "day": is_day})


def post_release(ctx, caller, params, body):
    st = ctx.state
    pkg, ver = body["package"], body["version"]
    known = st.peek("releases", pkg) or {}
    if ver in known:
        raise conflict("already_released", "package and version already released")
    updated = dict(known)
    updated[ver] = body["day"]
    st.put("releases", pkg, updated)
    return 201, {"release": {"package": pkg, "version": ver, "day": body["day"]}}


# advisories -------------------------------------------------------------------
def _ranges(v):
    return isinstance(v, list) and 1 <= len(v) <= 10 and all(versions.parse_range(r) is not None for r in v)


def validate_advisory(ctx, params, body):
    fields(body, {"advisory_id": _id, "package": _pkg, "ranges": _ranges,
                  "severity": int_in(0, 100), "likelihood": int_in(0, 1000), "day": is_day})


def post_advisory(ctx, caller, params, body):
    st = ctx.state
    if st.has("advisories", body["advisory_id"]):
        raise conflict("already_exists", "advisory exists")
    adv = {"advisory_id": body["advisory_id"], "package": body["package"], "ranges": body["ranges"],
           "severity": body["severity"], "likelihood": body["likelihood"],
           "published_day": body["day"], "exploited_day": None}
    st.put("advisories", adv["advisory_id"], adv)
    exposures.on_change(st, body["day"], advisory_id=adv["advisory_id"])
    return 201, {"advisory": adv}


def validate_day_only(ctx, params, body):
    fields(body, {"day": is_day})


def post_exploited(ctx, caller, params, body):
    st = ctx.state
    adv = st.get("advisories", params["advisory_id"])
    if adv is None:
        raise not_found("unknown advisory")
    if adv["exploited_day"] is not None:
        raise conflict("already_exploited", "advisory already flagged")
    adv["exploited_day"] = body["day"]
    st.put("advisories", adv["advisory_id"], adv)
    exposures.on_change(st, body["day"], advisory_id=adv["advisory_id"])
    return 200, {"advisory": adv}


def get_advisory(ctx, caller, params, body):
    adv = ctx.state.get("advisories", params["advisory_id"])
    if adv is None:
        raise not_found("unknown advisory")
    return 200, {"advisory": adv}


# deployments ------------------------------------------------------------------
def _view(rec):
    return {"deployment_id": rec["deployment_id"], "team_id": rec["team_id"],
            "criticality": rec["criticality"], "windows": rec["windows"],
            "packages": rec["packages"], "last_scan_day": rec["last_scan_day"]}


def get_deployment(ctx, caller, params, body):
    rec = ctx.state.get("deployments", params["deployment_id"])
    if rec is None:
        raise not_found("unknown deployment")
    return 200, {"deployment": _view(rec)}


def _entry(e):
    try:
        fields(e, {"package": _pkg, "version": _ver})
    except Exception:
        return False
    return True


def validate_scan(ctx, params, body):
    fields(body, {"day": is_day, "packages": lambda v: isinstance(v, list) and all(_entry(e) for e in v)})
    names = [e["package"] for e in body["packages"]]
    if len(set(names)) != len(names):
        raise bad("package listed twice")


def post_scan(ctx, caller, params, body):
    st = ctx.state
    rec = st.get("deployments", params["deployment_id"])
    if rec is None:
        raise not_found("unknown deployment")
    for e in body["packages"]:
        if e["version"] not in (st.peek("releases", e["package"]) or {}):
            raise conflict("unknown_release", "%s %s is not released" % (e["package"], e["version"]))
    rec["packages"] = sorted(({"package": e["package"], "version": e["version"]} for e in body["packages"]),
                             key=lambda e: e["package"])
    rec["last_scan_day"] = body["day"]
    st.put("deployments", rec["deployment_id"], rec)
    exposures.on_change(st, body["day"], deployment_id=rec["deployment_id"])
    return 200, {"deployment": _view(rec)}


def validate_change(ctx, params, body):
    fields(body, {"day": is_day}, {"criticality": int_in(1, 5), "windows": _windows})
    if "criticality" not in body and "windows" not in body:
        raise bad("criticality or windows required")


def post_change(ctx, caller, params, body):
    st = ctx.state
    rec = st.get("deployments", params["deployment_id"])
    if rec is None:
        raise not_found("unknown deployment")
    for k in ("criticality", "windows"):
        if k in body:
            rec[k] = body[k]
    st.put("deployments", rec["deployment_id"], rec)
    exposures.on_change(st, body["day"], deployment_id=rec["deployment_id"])
    return 200, {"deployment": _view(rec)}
