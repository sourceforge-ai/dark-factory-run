"""POST /plans (spec section 10 + stage 2): the plan is computed once, stored in collection "plans"
(key = str(day)) and journaled; never recomputed at restart."""
from . import exposures, freezes, planner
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
                            "packages": {(p.get("ecosystem", "plain"), p["package"]): p["version"]
                                         for p in d.get("packages") or ()}}
    releases = {(r.get("ecosystem", "plain"), r["package"]): [v["version"] for v in r["versions"]]
                for _, r in st.items("releases")}
    yanked = {(y["ecosystem"], y["package"], y["version"]) for _, y in st.items("yanks")}
    ups = planner.plan(body["day"], body["slots"], deployments, exposures.open_views(st), releases,
                       {aid: a for aid, a in st.items("advisories")}, yanked,
                       freezes.frozen_deployments(st, body["day"]))
    plan = {"day": body["day"], "slots": body["slots"], "upgrades": ups}
    st.put("plans", day, plan)
    return 201, {"plan": plan}
