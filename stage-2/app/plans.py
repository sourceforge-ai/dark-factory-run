"""POST /plans (spec section 10 + ecosystems). The plan is computed once, stored in collection
"plans" (key = str(day)) and journaled; it is never recomputed (restart replays the record).

The stage-1 planner works on plain `package -> MAJOR.MINOR.PATCH` worlds. Until the slot-sharing
planner (item C) lands, this module translates each (ecosystem, package) into a plain world: the
package becomes "eco/name" and every version becomes its rank among that package's released
versions ("0.0.<rank>", same versions share a rank); range bounds become the count of released ranks
older than the bound. The planner's answer is translated back to the release as released.
"""
from bisect import bisect_left

from . import exposures, planner, versions
from .api import conflict, fields, int_in, is_day


def validate_plan(ctx, params, body):
    fields(body, {"day": is_day, "slots": int_in(0, 1000)})


class _Ranks:
    """Rank space of one (ecosystem, package): sorted distinct version keys of its releases."""

    def __init__(self, eco, rec):
        self.eco = eco
        by_key = {}
        for r in (rec or {}).get("versions", ()):
            by_key.setdefault(versions.parse(eco, r["version"]), r["version"])
        self.keys = sorted(by_key)
        self.text = [by_key[k] for k in self.keys]

    def rank(self, text):
        return bisect_left(self.keys, versions.parse(self.eco, text))

    def tok(self, n):
        return "0.0.%d" % n


def post_plan(ctx, caller, params, body):
    st = ctx.state
    day = str(body["day"])
    if st.has("plans", day):
        raise conflict("already_planned", "a plan exists for this day")
    spaces = {}

    def space(eco, name):
        k = (eco, name)
        if k not in spaces:
            spaces[k] = _Ranks(eco, st.peek("releases", eco + "/" + name))
        return spaces[k]

    deployments = {}
    for did, d in st.items("deployments"):
        pk = {}
        for p in d.get("packages") or ():
            eco = p.get("ecosystem", "plain")
            sp = space(eco, p["package"])
            pk[eco + "/" + p["package"]] = sp.tok(sp.rank(p["version"]))
        deployments[did] = {"criticality": d["criticality"], "windows": d["windows"], "packages": pk}
    exps = []
    for e in exposures.open_views(st):
        sp = space(e["ecosystem"], e["package"])
        exps.append(dict(e, package=e["ecosystem"] + "/" + e["package"], version=sp.tok(sp.rank(e["version"]))))
    releases = {}
    for rec in (r for _, r in st.items("releases")):
        eco = rec.get("ecosystem", "plain")
        sp = space(eco, rec["package"])
        releases[eco + "/" + rec["package"]] = [sp.tok(i) for i in range(len(sp.keys))]
    advisories = {}
    for aid, a in st.items("advisories"):
        eco = a.get("ecosystem", "plain")
        sp = space(eco, a["package"])
        rs = [{"introduced": None if r["introduced"] is None else sp.tok(bisect_left(sp.keys, versions.parse(eco, r["introduced"]))),
               "fixed": None if r["fixed"] is None else sp.tok(bisect_left(sp.keys, versions.parse(eco, r["fixed"])))}
              for r in a["ranges"]]
        advisories[aid] = dict(a, package=eco + "/" + a["package"], ranges=rs)
    ups = []
    for u in planner.plan(body["day"], body["slots"], deployments, exps, releases, advisories):
        eco, _, name = u["package"].partition("/")
        sp = space(eco, name)
        ups.append({"deployment_id": u["deployment_id"], "ecosystem": eco, "package": name,
                    "version": sp.text[int(u["version"].rsplit(".", 1)[1])]})
    plan = {"day": body["day"], "slots": body["slots"], "upgrades": ups}
    st.put("plans", day, plan)
    return 201, {"plan": plan}
