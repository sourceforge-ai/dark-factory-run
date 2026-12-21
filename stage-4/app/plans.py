"""POST /plans (spec section 10 + ecosystems, slots, yanks, freezes). The plan is computed once, stored in
collection "plans" (key = str(day)) and journaled; it is never recomputed (restart replays the record).

The planner (app.planner, item C) is pure: this module only builds its inputs from the state.
  deployments {id: {criticality, windows, packages: {(ecosystem, name): version_text}}}
  releases    {(ecosystem, name): [{"version": text as released, "requires": [{"package", "range"}]}]}
  yanked      {(ecosystem, name, release text)}  (every spelling of a yanked version is yanked)
  frozen      deployment ids frozen on the plan's day
"""
from . import acceptances, exposures, freezes, planner, versions, yanks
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
    releases = {}
    for _, rec in st.items("releases"):
        eco = rec.get("ecosystem", "plain")
        releases[(eco, rec["package"])] = [
            {"version": r["version"],
             "requires": [{"package": q["package"], "range": dict(q["range"])} for q in r.get("requires") or ()]}
            for r in rec.get("versions", ())]
    yanked_keys = yanks.yanked_keys(st)
    yanked = set()
    for (eco, name), texts in releases.items():
        for r in texts:
            t = r["version"]
            if (eco, name, versions.parse(eco, t)) in yanked_keys:
                yanked.add((eco, name, t))
    advisories = {aid: dict(a, ecosystem=a.get("ecosystem", "plain")) for aid, a in st.items("advisories")}
    exps = exposures.open_views(st)
    accepted = frozenset((e["deployment_id"], e["advisory_id"]) for e in exps
                         if acceptances.accepted_until(st, e["deployment_id"], e["advisory_id"], body["day"]) is not None)
    ups = planner.plan(body["day"], body["slots"], deployments, exps, releases, advisories,
                       yanked=frozenset(yanked), frozen=frozenset(freezes.frozen_deployments(st, body["day"])),
                       accepted=accepted)
    plan = {"day": body["day"], "slots": body["slots"], "upgrades": ups}
    st.put("plans", day, plan)
    return 201, {"plan": plan}
