"""K4: accepted risk (stage-4 spec "Accepted risk"), POST /acceptances.

Collection "acceptances": key dep + "\\x00" + adv -> [[from, until], ...] in the order accepted (journaled and
exported like any collection). An exposure of the pair is *accepted* on day d when some interval has
from <= d <= until; `accepted_until(state, dep, adv, d)` is the highest until among those, else None. The
acceptance belongs to the pair, not to one exposure instance, so it also covers a later new exposure of the pair.
Readers (exposures, history, plans) call `accepted_until`; a day with it set has overdue false and weight 0.
"""
from . import exposures, history
from .api import ApiError, bad, conflict, fields, is_day, matches, not_found

COLL = "acceptances"
_ID = matches(r"[A-Za-z0-9_.:-]{1,64}")


def intervals(state, dep, adv):
    return state.peek(COLL, exposures.key(dep, adv)) or ()


def accepted_until(state, dep, adv, day):
    best = None
    for lo, hi in intervals(state, dep, adv):
        if lo <= day <= hi and (best is None or hi > best):
            best = hi
    return best


def validate_acceptance(ctx, params, body):
    fields(body, {"deployment_id": _ID, "advisory_id": _ID, "until": is_day, "day": is_day})
    if body["until"] < body["day"]:
        raise bad("until must be a day at least day")


def post_acceptance(ctx, caller, params, body):
    st = ctx.state
    dep_id, adv_id = body["deployment_id"], body["advisory_id"]
    d = st.peek("deployments", dep_id)
    if d is None or (caller.role == "team" and d["team_id"] != caller.team_id):
        raise not_found("unknown deployment")
    if not st.has(exposures.COLL, exposures.key(dep_id, adv_id)):
        raise conflict("not_exposed", "no open exposure of this deployment to this advisory")
    k = exposures.key(dep_id, adv_id)
    ivs = [list(x) for x in intervals(st, dep_id, adv_id)]
    ivs.append([body["day"], body["until"]])
    history.touch(st, body["day"])
    st.put(COLL, k, ivs)
    exposures.cache(st).dirty.add(dep_id)
    return 201, {"acceptance": {"deployment_id": dep_id, "advisory_id": adv_id, "from": body["day"],
                                "until": body["until"]}}
