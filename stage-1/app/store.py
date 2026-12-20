"""Service state: one plain JSON-serialisable dict, plus world/import validation.

State layout (everything the service knows; export/import is this dict):
  tokens          {token: identity}      current tokens ("feed", "scanner", "ops", "team:<id>")
  ever            {token: true}          every token any caller has ever held
  identity_token  {identity: token}      the current token of each caller
  teams           {team_id: true}
  deployments     {deployment_id: {"team_id","criticality","windows"}}  (domain code may add fields)
  highest_day     int                    highest day accepted with a 200/201
  releases        {package: {version: day}}
  idem            {identity: {key: {"fp","status","resp"}}}              completed responses (section 12)
  domain          {}                     free for the domain wiring (advisories, scans, plans, ...)
"""
import copy
import hashlib
import json

from app.core import invalid
from app.validate import fields, is_id, is_int, need

FORMAT = "exposure-state"
VERSION = 1
KEYS = ("tokens", "ever", "identity_token", "teams", "deployments", "highest_day",
        "releases", "idem", "domain")


def empty_state():
    return {"tokens": {}, "ever": {}, "identity_token": {}, "teams": {}, "deployments": {},
            "highest_day": 0, "releases": {}, "idem": {}, "domain": {}}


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
        need(is_int(d["criticality"]) and 1 <= d["criticality"] <= 5, "bad criticality")
        w = d["windows"]
        need(isinstance(w, list) and w and all(is_int(x) and 0 <= x <= 6 for x in w)
             and len(set(w)) == len(w), "bad windows")
        st["deployments"][d["deployment_id"]] = {"team_id": d["team_id"],
                                                 "criticality": d["criticality"], "windows": list(w)}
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
