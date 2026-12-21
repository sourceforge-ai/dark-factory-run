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


def from_stage2(snap):
    """Stage-2 state (or a stage-1 one already passed through from_stage1) -> stage-3 shapes: every release
    requires nothing ("requires": []). The as_of floor (the document's highest day) is set by history.seed in
    the import path, because a document without "hist_meta" counts as an older-stage import. Idempotency
    records stay untouched (no "requires"/"via" in replayed bodies)."""
    snap = copy.deepcopy(snap)
    for rec in (snap["data"].get("releases") or {}).values():
        for entry in rec.get("versions") or ():
            entry.setdefault("requires", [])
    return snap


def from_stage3(snap):
    """Stage-3 state (or an older one already passed through the earlier steps) -> stage-4 shapes: advisories
    were never amended or withdrawn (amended_day, withdrawn_day null); there are no acceptances. Idempotency
    records stay untouched, so replayed bodies carry no new keys. The document's own highest day is the floor
    for scans and `known`; hist_meta of a stage-3 document is kept as it is."""
    snap = copy.deepcopy(snap)
    for adv in (snap["data"].get("advisories") or {}).values():
        adv.setdefault("amended_day", None)
        adv.setdefault("withdrawn_day", None)
    return snap
