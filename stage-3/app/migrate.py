"""Taking over the state of a stage-1 service (stage-2 "Upgrades"; S15, S29).

A stage-1 export (format "exposure-export", version 1, checksum prefix "exposure-v1|") holds a snapshot
{"data", "day", "idem"}. Every package in it is in ecosystem `plain`. `from_stage1` returns the snapshot in
this stage's state shapes:
  releases     {package: {version: day}}              -> {"plain/<package>": {ecosystem, package, versions: [{version, day}]}}
                                                         (versions in the order they were released)
  advisories   gain "ecosystem": "plain"
  deployments  each packages entry gains "ecosystem": "plain"
  exposures    gain "ecosystem": "plain"
  plans        each upgrade gains "ecosystem": "plain"
Everything else (teams, tokens, tokens_seen, changes inside deployments, day) and all idempotency records stay
exactly as they were, so completed responses replay byte for byte, without an "ecosystem" field.
"""
import copy

ECO = "plain"


def from_stage1(snap):
    snap = copy.deepcopy(snap)
    data = snap["data"]

    releases = {}
    for package, versions in (data.get("releases") or {}).items():
        releases[ECO + "/" + package] = {
            "ecosystem": ECO, "package": package,
            "versions": [{"version": v, "day": d} for v, d in versions.items()]}
    if "releases" in data:
        data["releases"] = releases

    for adv in (data.get("advisories") or {}).values():
        adv["ecosystem"] = ECO

    for dep in (data.get("deployments") or {}).values():
        dep["packages"] = [dict({"ecosystem": ECO}, **p) for p in dep.get("packages") or ()]

    for exp in (data.get("exposures") or {}).values():
        exp["ecosystem"] = ECO

    for plan in (data.get("plans") or {}).values():
        plan["upgrades"] = [dict({"deployment_id": u["deployment_id"], "ecosystem": ECO},
                                 **{k: v for k, v in u.items() if k != "deployment_id"})
                            for u in plan.get("upgrades") or ()]
    return snap


FLOOR_COLL = "import_floor"
FLOOR_KEY = "floor"


def floor_of(state):
    """The lowest day `as_of` may name after a stage-1/stage-2 import (the highest day the imported document
    recorded), or None when the state was not imported from an older stage. Stored in the ordinary collection
    "import_floor" (key "floor" -> {"day": n}), so the journal and our own exports carry it."""
    rec = state.peek(FLOOR_COLL, FLOOR_KEY)
    return None if rec is None else rec["day"]


def from_stage2(snap):
    """Stage-2 state (or a stage-1 one already passed through from_stage1) -> stage-3 shapes: every release
    requires nothing ("requires": []), and the document's highest day becomes the `as_of` floor (the history
    before the import is unknown; the imported state is the history base). Idempotency records stay untouched
    (no "requires"/"via" in replayed bodies)."""
    snap = copy.deepcopy(snap)
    data = snap["data"]
    for rec in (data.get("releases") or {}).values():
        for entry in rec.get("versions") or ():
            entry.setdefault("requires", [])
    data[FLOOR_COLL] = {FLOOR_KEY: {"day": snap["day"]}}
    return snap
