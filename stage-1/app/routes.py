"""The domain's endpoints (spec sections 7 to 11), over the exposure engine and the planner."""
import re
from itertools import islice

from app import planner
from app.core import ApiError, Route, not_found
from app.exposure import Engine
from app.validate import (fields, is_criticality, is_day, is_id, is_int, is_package, is_version,
                          is_windows, need)
from app.versions import valid_range

DEPLOYMENT = r"/deployments/(?P<deployment_id>[^/]+)"
ADVISORY = r"/advisories/(?P<advisory_id>[^/]+)"


# --- ids in the path -----------------------------------------------------------------------
def deployment_exists(ctx):
    """Another team's deployment is as unknown to a team as one that does not exist."""
    _visible(ctx, ctx.params["deployment_id"])


def advisory_exists(ctx):
    if ctx.params["advisory_id"] not in ctx.state["advisories"]:
        raise not_found("unknown advisory")


def _visible(ctx, deployment_id):
    deployment = ctx.state["deployments"].get(deployment_id)
    if deployment is None or ctx.team_id not in (None, deployment["team_id"]):
        raise not_found("unknown deployment")


# --- advisories ----------------------------------------------------------------------------
def advisory_validate(ctx, body):
    fields(body, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"))
    need(is_id(body["advisory_id"]), "bad advisory_id")
    need(is_package(body["package"]), "bad package")
    ranges = body["ranges"]
    need(isinstance(ranges, list) and 1 <= len(ranges) <= 10 and all(map(valid_range, ranges)),
         "ranges must be 1 to 10 valid ranges")
    need(is_int(body["severity"]) and 0 <= body["severity"] <= 100, "bad severity")
    need(is_int(body["likelihood"]) and 0 <= body["likelihood"] <= 1000, "bad likelihood")
    need(is_day(body["day"]), "bad day")
    return body


def advisory_publish(ctx, data):
    if data["advisory_id"] in ctx.state["advisories"]:
        raise ApiError(409, "already_exists", "that advisory is already published")
    Engine(ctx.state).publish_advisory(data, data["day"])
    return 201, _advisory(ctx, data["advisory_id"])


def day_validate(ctx, body):
    fields(body, ("day",))
    need(is_day(body["day"]), "bad day")
    return body


def advisory_exploited(ctx, data):
    advisory_id = ctx.params["advisory_id"]
    if ctx.state["advisories"][advisory_id]["exploited_day"] is not None:
        raise ApiError(409, "already_exploited", "that advisory is already flagged")
    Engine(ctx.state).flag_exploited(advisory_id, data["day"])
    return 200, _advisory(ctx, advisory_id)


def advisory_get(ctx, data):
    return 200, _advisory(ctx, ctx.params["advisory_id"])


def _advisory(ctx, advisory_id):
    # a copy: the answer is kept for retries and must not change when the advisory is flagged
    return {"advisory": dict(ctx.state["advisories"][advisory_id])}


# --- deployments ---------------------------------------------------------------------------
def scan_validate(ctx, body):
    fields(body, ("day", "packages"))
    need(is_day(body["day"]), "bad day")
    need(isinstance(body["packages"], list), "packages must be a list")
    for row in body["packages"]:
        fields(row, ("package", "version"))
        need(is_package(row["package"]), "bad package")
        need(is_version(row["version"]), "bad version")
    packages = {row["package"]: row["version"] for row in body["packages"]}
    need(len(packages) == len(body["packages"]), "a package is listed twice")
    return {"day": body["day"], "packages": packages}


def scan_apply(ctx, data):
    for package, version in data["packages"].items():
        if version not in ctx.state["releases"].get(package, ()):
            raise ApiError(409, "unknown_release", f"{package} {version} has not been released")
    Engine(ctx.state).apply_scan(ctx.params["deployment_id"], data["day"], data["packages"])
    return deployment_get(ctx, data)


def change_validate(ctx, body):
    fields(body, ("day",), ("criticality", "windows"))
    need(is_day(body["day"]), "bad day")
    need(len(body) > 1, "criticality or windows is required")
    need("criticality" not in body or is_criticality(body["criticality"]), "bad criticality")
    need("windows" not in body or is_windows(body["windows"]), "bad windows")
    return body


def change_apply(ctx, data):
    Engine(ctx.state).change(ctx.params["deployment_id"], **data)
    return deployment_get(ctx, data)


def deployment_get(ctx, data):
    deployment_id = ctx.params["deployment_id"]
    d = ctx.state["deployments"][deployment_id]
    return 200, {"deployment": {
        "deployment_id": deployment_id, "team_id": d["team_id"],
        "criticality": d["criticality"][-1][1], "windows": d["windows"],
        "packages": [{"package": p, "version": v} for p, v in sorted(d["packages"].items())],
        "last_scan_day": d["last_scan_day"]}}


# --- exposures and the summary -------------------------------------------------------------
def exposures_check(ctx):
    for deployment_id in ctx.query.get("deployment_id", ()):
        _visible(ctx, deployment_id)


def exposures_validate(ctx, body):
    need(set(ctx.query) <= {"deployment_id", "limit", "after"}, "unknown query parameter")
    need(all(len(values) == 1 for values in ctx.query.values()), "a parameter is given twice")
    query = {name: values[0] for name, values in ctx.query.items()}
    limit, after = query.get("limit", "100"), ("", "")
    need(re.fullmatch("[0-9]{1,3}", limit) and 1 <= int(limit) <= 500, "limit is 1 to 500")
    if "after" in query:
        after = tuple(query["after"].split("/"))
        need(len(after) == 2 and all(map(is_id, after)), "after is <deployment_id>/<advisory_id>")
    if "deployment_id" in query:
        shown = [query["deployment_id"]]
    else:
        shown = [i for i, d in ctx.state["deployments"].items()
                 if ctx.team_id in (None, d["team_id"])]
    return {"shown": shown, "limit": int(limit), "after": after}


def exposures_get(ctx, data):
    rows = list(islice(Engine(ctx.state).exposures(ctx.state["highest_day"], data["shown"],
                                                   data["after"]), data["limit"] + 1))
    return 200, {"exposures": rows[:data["limit"]], "has_more": len(rows) > data["limit"]}


def summary_get(ctx, data):
    return 200, Engine(ctx.state).summary(ctx.state["highest_day"])


# --- plans ---------------------------------------------------------------------------------
def plan_validate(ctx, body):
    fields(body, ("day", "slots"))
    need(is_day(body["day"]), "bad day")
    need(is_int(body["slots"]) and 0 <= body["slots"] <= 1000, "slots is 0 to 1000")
    return body


def plan_make(ctx, data):
    day, slots, plans = data["day"], data["slots"], ctx.state["plans"]
    if str(day) in plans:
        raise ApiError(409, "already_planned", "that day already has a plan")
    if ctx.recorded:
        plans[str(day)] = ctx.recorded["plan"]
    else:
        engine = Engine(ctx.state)
        plans[str(day)] = {"day": day, "slots": slots, "upgrades": planner.plan(
            day, slots, engine.planner_deployments(), engine.open_exposures(day),
            engine.planner_releases(), engine.planner_advisories())}
    return 201, {"plan": plans[str(day)]}


ROUTES = [
    Route("POST", "/advisories", {"feed"}, advisory_publish, advisory_validate, keyed=True),
    Route("POST", ADVISORY + "/exploited", {"feed"}, advisory_exploited, day_validate,
          advisory_exists, keyed=True),
    Route("GET", ADVISORY, {"ops"}, advisory_get, check=advisory_exists),
    Route("POST", DEPLOYMENT + "/scans", {"scanner"}, scan_apply, scan_validate,
          deployment_exists, keyed=True),
    Route("POST", DEPLOYMENT + "/changes", {"ops"}, change_apply, change_validate,
          deployment_exists, keyed=True),
    Route("GET", DEPLOYMENT, {"team", "ops"}, deployment_get, check=deployment_exists),
    Route("GET", "/exposures", {"team", "ops"}, exposures_get, exposures_validate,
          exposures_check),
    Route("GET", "/summary", {"ops"}, summary_get),
    Route("POST", "/plans", {"ops"}, plan_make, plan_validate, keyed=True, recorded=True),
]
