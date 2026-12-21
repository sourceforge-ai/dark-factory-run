"""W4 glue: POST /plans (spec section 10). The plan is computed once, stored in collection
"plans" (key = str(day)) and journaled; it is never recomputed (restart replays the record)."""
from . import exposures, planner
from .api import conflict, fields, int_in, is_day


def validate_plan(ctx, params, body):
    fields(body, {"day": is_day, "slots": int_in(0, 1000)})


def post_plan(ctx, caller, params, body):
    st = ctx.state
    day = str(body["day"])
    if st.has("plans", day):
        raise conflict("already_planned", "a plan exists for this day")
    deployments = {}
    for did, d in st.items("deployments"):
        deployments[did] = {"criticality": d["criticality"], "windows": d["windows"],
                            "packages": {p["package"]: p["version"] for p in d.get("packages") or ()}}
    exps = [exposures._view(st, e, st.day) for _, e in st.items(exposures.COLL)]
    releases = {pkg: list(vs) for pkg, vs in st.items("releases")}
    advisories = {aid: a for aid, a in st.items("advisories")}
    ups = planner.plan(body["day"], body["slots"], deployments, exps, releases, advisories)
    plan = {"day": body["day"], "slots": body["slots"], "upgrades": ups}
    st.put("plans", day, plan)
    return 201, {"plan": plan}
