"""W2/B: releases, advisories, scans, deployments, changes (spec sections 3, 6, 7, 8 + stage 2 ecosystems).

A package is (ecosystem, name); `pkey(ecosystem, name)` = "ecosystem/name" keys state collections.
State:
  "releases"  {pkey: {"ecosystem", "package", "versions": [{"version": text as released, "day"}]}}
  "advisories" {id: {advisory_id, ecosystem, package, ranges (as published), severity, likelihood,
                     published_day, exploited_day}}
  "deployments" {id: {deployment_id, team_id, criticality, windows, packages: [{ecosystem, package,
                      version (as the latest scan wrote it)}] ordered by (ecosystem, package), last_scan_day}}
  A release entry also carries "requires": [{"package", "range": {"introduced", "fixed"}}] as written ([] if none;
  entries written before stage 3 have no key and read as []).
Same-version lookups (`find_release`) use versions.parse keys, never text equality.
Helpers for other items: pkey, find_release(state, eco, pkg, text), ecosystem_of(entry).
"""
from . import exposures, history, versions
from .api import bad, conflict, fields, is_day, is_int, int_in, not_found

_pkg = versions.valid_package
_id = versions.valid_id
ECOSYSTEMS = versions.ECOSYSTEMS


def pkey(ecosystem, package):
    return ecosystem + "/" + package


def _eco_ok(v):
    return isinstance(v, str) and v in ECOSYSTEMS


def eco_of(body):
    return body.get("ecosystem", "plain")


def check_version(ecosystem, text):
    """422 unless text is a version of the ecosystem (also non-strings and > 64 characters)."""
    try:
        return versions.parse(ecosystem, text)
    except ValueError:
        raise bad("invalid version")


def find_release(state, ecosystem, package, text):
    """The release record {ecosystem, package, version (as released), day} whose version is the same
    version as `text` in the ecosystem, or None."""
    rec = state.peek("releases", pkey(ecosystem, package))
    if rec is None:
        return None
    try:
        want = versions.parse(ecosystem, text)
    except ValueError:
        return None
    for r in rec["versions"]:
        if versions.parse(ecosystem, r["version"]) == want:
            return {"ecosystem": ecosystem, "package": package, "version": r["version"], "day": r["day"]}
    return None


def requires_of(state, ecosystem, package, version_text):
    """The requirements, as written, of the release that is the same version as version_text; [] when the
    release has none or does not exist."""
    rec = state.peek("releases", pkey(ecosystem, package))
    if rec is None:
        return []
    try:
        want = versions.parse(ecosystem, version_text)
    except ValueError:
        return []
    for r in rec["versions"]:
        if versions.parse(ecosystem, r["version"]) == want:
            return [{"package": q["package"], "range": dict(q["range"])} for q in r.get("requires") or ()]
    return []


def _check_requires(eco, package, reqs):
    if not isinstance(reqs, list) or len(reqs) > 10:
        raise bad("requires must be a list of at most 10")
    seen = set()
    for q in reqs:
        fields(q, {"package": _pkg, "range": lambda v: isinstance(v, dict)})
        name = q["package"]
        if name == package:
            raise bad("a release cannot require its own package")
        if name in seen:
            raise bad("package required twice")
        seen.add(name)
        if versions.parse_range_in(eco, q["range"]) is None:
            raise bad("invalid range")


def _windows(w):
    return (isinstance(w, list) and len(w) > 0 and all(is_int(x) and 0 <= x <= 6 for x in w)
            and len(set(w)) == len(w))


# releases ---------------------------------------------------------------------
def validate_release(ctx, params, body):
    fields(body, {"package": _pkg, "version": lambda v: isinstance(v, str), "day": is_day},
           {"ecosystem": _eco_ok, "requires": lambda v: isinstance(v, list)})
    check_version(eco_of(body), body["version"])
    if "requires" in body:
        _check_requires(eco_of(body), body["package"], body["requires"])


def post_release(ctx, caller, params, body):
    st = ctx.state
    eco, pkg, ver = eco_of(body), body["package"], body["version"]
    if find_release(st, eco, pkg, ver) is not None:
        raise conflict("already_released", "package and version already released")
    rec = st.get("releases", pkey(eco, pkg)) or {"ecosystem": eco, "package": pkg, "versions": []}
    reqs = body.get("requires", [])
    rec["versions"].append({"version": ver, "day": body["day"], "requires": reqs})
    st.put("releases", pkey(eco, pkg), rec)
    return 201, {"release": {"ecosystem": eco, "package": pkg, "version": ver, "day": body["day"],
                             "requires": reqs}}


# advisories -------------------------------------------------------------------
def validate_advisory(ctx, params, body):
    fields(body, {"advisory_id": _id, "package": _pkg, "ranges": lambda v: isinstance(v, list) and 1 <= len(v) <= 10,
                  "severity": int_in(0, 100), "likelihood": int_in(0, 1000), "day": is_day},
           {"ecosystem": _eco_ok})
    eco = eco_of(body)
    for r in body["ranges"]:
        if versions.parse_range_in(eco, r) is None:
            raise bad("invalid range")


def post_advisory(ctx, caller, params, body):
    st = ctx.state
    if st.has("advisories", body["advisory_id"]):
        raise conflict("already_exists", "advisory exists")
    adv = {"advisory_id": body["advisory_id"], "ecosystem": eco_of(body), "package": body["package"],
           "ranges": body["ranges"], "severity": body["severity"], "likelihood": body["likelihood"],
           "published_day": body["day"], "exploited_day": None, "amended_day": None, "withdrawn_day": None}
    st.put("advisories", adv["advisory_id"], adv)
    history.record_advisory(st, adv["advisory_id"], body["day"], "p", adv["ranges"], adv["severity"])
    exposures.on_change(st, body["day"], advisory_id=adv["advisory_id"])
    return 201, {"advisory": adv}


def validate_day_only(ctx, params, body):
    fields(body, {"day": is_day})


def validate_exploited(ctx, params, body):
    fields(body, {"day": is_day}, {"since": is_int})
    if "since" in body and not 0 <= body["since"] <= body["day"]:
        raise bad("since must be a day from 0 to day")


def validate_amendment(ctx, params, body):
    fields(body, {"day": is_day}, {"ranges": lambda v: isinstance(v, list) and 1 <= len(v) <= 10,
                                   "severity": int_in(0, 100)})
    if "ranges" not in body and "severity" not in body:
        raise bad("ranges or severity required")
    eco = ctx.state.peek("advisories", params["advisory_id"]).get("ecosystem", "plain")
    for r in body.get("ranges", ()):
        if versions.parse_range_in(eco, r) is None:
            raise bad("invalid range")


def _live_advisory(st, advisory_id):
    adv = st.get("advisories", advisory_id)
    if adv is None:
        raise not_found("unknown advisory")
    if adv.get("withdrawn_day") is not None:
        raise conflict("withdrawn", "advisory is withdrawn")
    return adv


def post_amendment(ctx, caller, params, body):
    st = ctx.state
    adv = _live_advisory(st, params["advisory_id"])
    if "ranges" in body:
        adv["ranges"] = body["ranges"]
    if "severity" in body:
        adv["severity"] = body["severity"]
    adv["amended_day"] = body["day"]
    history.record_advisory(st, adv["advisory_id"], body["day"], "a", body.get("ranges"), body.get("severity"))
    st.put("advisories", adv["advisory_id"], adv)
    exposures.on_change(st, body["day"], advisory_id=adv["advisory_id"])
    return 200, {"advisory": adv}


def post_withdrawal(ctx, caller, params, body):
    st = ctx.state
    adv = _live_advisory(st, params["advisory_id"])
    adv["withdrawn_day"] = body["day"]
    history.record_advisory(st, adv["advisory_id"], body["day"], "w")
    st.put("advisories", adv["advisory_id"], adv)
    exposures.on_change(st, body["day"], advisory_id=adv["advisory_id"])
    return 200, {"advisory": adv}


def post_exploited(ctx, caller, params, body):
    st = ctx.state
    adv = _live_advisory(st, params["advisory_id"])
    if adv["exploited_day"] is not None:
        raise conflict("already_exploited", "advisory already flagged")
    since = body.get("since", body["day"])
    if since < adv["published_day"]:
        raise conflict("before_publication", "since is before the advisory was published")
    adv["exploited_day"] = since
    st.put("advisories", adv["advisory_id"], adv)
    history.record_flag(st, adv["advisory_id"], since)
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
    as_of = history.parse_as_of(ctx)
    if as_of is not None:
        return 200, {"deployment": history.deployment_as_of(ctx.state, rec, as_of)}
    return 200, {"deployment": _view(rec)}


def validate_scan(ctx, params, body):
    fields(body, {"day": is_day, "packages": lambda v: isinstance(v, list)})
    seen = set()
    for e in body["packages"]:
        fields(e, {"package": _pkg, "version": lambda v: isinstance(v, str)}, {"ecosystem": _eco_ok})
        check_version(eco_of(e), e["version"])
        k = (eco_of(e), e["package"])
        if k in seen:
            raise bad("package listed twice")
        seen.add(k)


def post_scan(ctx, caller, params, body):
    st = ctx.state
    rec = st.get("deployments", params["deployment_id"])
    if rec is None:
        raise not_found("unknown deployment")
    for e in body["packages"]:
        if find_release(st, eco_of(e), e["package"], e["version"]) is None:
            raise conflict("unknown_release", "%s %s %s is not released" % (eco_of(e), e["package"], e["version"]))
    packages = sorted(({"ecosystem": eco_of(e), "package": e["package"], "version": e["version"]}
                       for e in body["packages"]), key=lambda e: (e["ecosystem"], e["package"]))
    pos, after = history.record_scan(st, rec["deployment_id"], body["day"], packages, st.cur_seq)
    if after == 0:                       # the latest scan of the deployment in moment order: it runs these
        rec["packages"] = packages
        rec["last_scan_day"] = body["day"]
        st.put("deployments", rec["deployment_id"], rec)
    if body["day"] >= st.day:
        exposures.on_change(st, body["day"], deployment_id=rec["deployment_id"])
    else:
        history.late_scan(st, rec["deployment_id"], pos, st.cur_seq)
    return 200, {"deployment": _view(st.peek("deployments", rec["deployment_id"]))}


def validate_change(ctx, params, body):
    fields(body, {"day": is_day}, {"criticality": int_in(1, 5), "windows": _windows})
    if "criticality" not in body and "windows" not in body:
        raise bad("criticality or windows required")


def post_change(ctx, caller, params, body):
    st = ctx.state
    rec = st.get("deployments", params["deployment_id"])
    if rec is None:
        raise not_found("unknown deployment")
    before = (rec["criticality"], rec["windows"])
    for k in ("criticality", "windows"):
        if k in body:
            rec[k] = body[k]
    st.put("deployments", rec["deployment_id"], rec)
    history.record_change(st, rec["deployment_id"], before, body["day"], rec["criticality"], rec["windows"])
    exposures.on_change(st, body["day"], deployment_id=rec["deployment_id"])
    return 200, {"deployment": _view(rec)}
