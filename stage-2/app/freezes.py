"""POST /freezes (stage-2 "Freezes"; S14, S28).

State: collection "freezes" {deployment_id: [{"from","until","day"}, ...]}. A deployment is frozen on every
day within [from, until] (inclusive) of any of its freezes.
"""
from .api import bad, fields, is_day, not_found
from . import versions


def is_frozen(state, deployment_id, day):
    for f in state.peek("freezes", deployment_id) or ():
        if f["from"] <= day <= f["until"]:
            return True
    return False


def frozen_deployments(state, day):
    """Set of deployment ids frozen on `day` (for the planner)."""
    return {d for d, fs in state.items("freezes") if any(f["from"] <= day <= f["until"] for f in fs)}


def validate_freeze(ctx, params, body):
    fields(body, {"deployment_id": versions.valid_id, "from": is_day, "until": is_day, "day": is_day})
    if body["from"] < body["day"] or body["until"] < body["from"]:
        raise bad("from must be >= day and until >= from")


def post_freeze(ctx, caller, params, body):
    st = ctx.state
    dep = st.peek("deployments", body["deployment_id"])
    if dep is None or (caller.role == "team" and dep["team_id"] != caller.team_id):
        raise not_found("unknown deployment")
    rec = {"from": body["from"], "until": body["until"], "day": body["day"]}
    st.put("freezes", body["deployment_id"], list(st.peek("freezes", body["deployment_id"]) or ()) + [rec])
    return 201, {"freeze": dict(deployment_id=body["deployment_id"], **rec)}
