"""Service state: one plain JSON-serialisable dict, plus world/import validation.

State layout (everything the service knows; export/import is this dict):
  tokens          {token: identity}      current tokens ("feed", "scanner", "ops", "team:<id>")
  ever            {token: true}          every token any caller has ever held
  identity_token  {identity: token}      the current token of each caller
  teams           {team_id: true}
  highest_day     int                    highest day accepted with a 200/201
  idem            {identity: {key: {"fp","status","resp"}}}              completed responses (section 12)
  plans           {day as text: plan}    as section 10 shows them
  deployments, releases, advisories, exposures    what app.exposure.Engine keeps; this dict is
                                         its state, so Engine(state) works on the live service
"""
import copy
import hashlib
import json

from app.exposure import Engine
from app.validate import fields, is_criticality, is_id, is_int, is_windows, need

FORMAT = "exposure-state"
VERSION = 1
KEYS = ("tokens", "ever", "identity_token", "teams", "deployments", "highest_day",
        "releases", "advisories", "exposures", "plans", "idem")


def empty_state():
    return {"tokens": {}, "ever": {}, "identity_token": {}, "teams": {}, "deployments": {},
            "highest_day": 0, "releases": {}, "advisories": {}, "exposures": {}, "plans": {},
            "idem": {}}


def state_from_world(world):
    """Validate a /_test/reset body and build the state. Raises ApiError(422)."""
    fields(world, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    need(isinstance(world["teams"], list) and isinstance(world["deployments"], list), "lists required")
    st = empty_state()

    def add_token(tok, identity):
        need(isinstance(tok, str) and tok != "", "token must be a non-empty string")
        need(tok not in st["ever"], "token is not unique")
        st["tokens"][tok] = identity
        st["ever"][tok] = True
        st["identity_token"][identity] = tok

    for role in ("feed", "scanner", "ops"):
        add_token(world[role + "_token"], role)
    for t in world["teams"]:
        fields(t, ("team_id", "token"))
        need(is_id(t["team_id"]), "bad team_id")
        need(t["team_id"] not in st["teams"], "duplicate team_id")
        st["teams"][t["team_id"]] = True
        add_token(t["token"], "team:" + t["team_id"])
    for d in world["deployments"]:
        fields(d, ("deployment_id", "team_id", "criticality", "windows"))
        need(is_id(d["deployment_id"]), "bad deployment_id")
        need(d["deployment_id"] not in st["deployments"], "duplicate deployment_id")
        need(d["team_id"] in st["teams"] if isinstance(d["team_id"], str) else False, "unknown team")
        need(is_criticality(d["criticality"]), "bad criticality")
        need(is_windows(d["windows"]), "bad windows")
        Engine(st).add_deployment(d["deployment_id"], d["team_id"], d["criticality"], d["windows"])
    return st


def checksum(state):
    blob = json.dumps(state, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(blob.encode("ascii")).hexdigest()


def export_doc(state):
    return {"format": FORMAT, "version": VERSION, "state": state, "checksum": checksum(state)}


def state_from_doc(doc):
    """Validate a document produced by export_doc. Raises ApiError(422)."""
    fields(doc, ("format", "version", "state", "checksum"))
    need(doc["format"] == FORMAT and doc["version"] == VERSION, "not an export of this service")
    s = doc["state"]
    need(isinstance(s, dict) and set(s) == set(KEYS), "bad state")
    need(doc["checksum"] == checksum(s), "the document was altered")
    for k in KEYS:
        if k == "highest_day":
            need(is_int(s[k]) and s[k] >= 0, "bad highest_day")
        else:
            need(isinstance(s[k], dict), "bad " + k)
    need(all(isinstance(v, str) for v in s["tokens"].values()), "bad tokens")
    need(set(s["tokens"]) <= set(s["ever"]), "bad tokens")
    need(all(isinstance(v, dict) for v in s["deployments"].values()), "bad deployments")
    for scope in s["idem"].values():
        need(isinstance(scope, dict) and all(isinstance(r, dict) and set(r) == {"fp", "status", "resp"}
                                             for r in scope.values()), "bad idem")
    return copy.deepcopy(s)
