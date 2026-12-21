"""Reset world building and POST /tokens."""
from .api import ApiError, bad, fields, is_day, is_int, not_found, conflict

_nes = lambda v: isinstance(v, str) and v != ""


def build_world(body):
    """Validate a reset body; returns a State snapshot dict. Raises 422."""
    fields(body, {"teams": lambda v: isinstance(v, list), "deployments": lambda v: isinstance(v, list),
                  "feed_token": _nes, "scanner_token": _nes, "ops_token": _nes})
    tokens, teams, deps = {}, {}, {}

    def tok(t, who):
        if t in tokens:
            raise bad("duplicate token")
        tokens[t] = who
    tok(body["feed_token"], "feed")
    tok(body["scanner_token"], "scanner")
    tok(body["ops_token"], "ops")
    for t in body["teams"]:
        fields(t, {"team_id": _nes, "token": _nes})
        if t["team_id"] in teams:
            raise bad("duplicate team")
        teams[t["team_id"]] = {"team_id": t["team_id"]}
        tok(t["token"], "team:" + t["team_id"])
    for d in body["deployments"]:
        def wins(w):
            return (isinstance(w, list) and w and all(is_int(x) and 0 <= x <= 6 for x in w)
                    and len(set(w)) == len(w))
        fields(d, {"deployment_id": _nes, "team_id": _nes,
                   "criticality": lambda v: is_int(v) and 1 <= v <= 5, "windows": wins})
        if d["deployment_id"] in deps or d["team_id"] not in teams:
            raise bad("bad deployment")
        deps[d["deployment_id"]] = dict(d, packages=[], last_scan_day=None)
    return {"data": {"teams": teams, "deployments": deps, "tokens": tokens,
                     "tokens_seen": {t: 1 for t in tokens}, "hist_meta": {"floor": {"day": 0}}},
            "day": 0, "idem": []}


def validate_token(ctx, params, body):
    if not isinstance(body, dict):
        raise bad("body must be an object")
    kind = "role" if "role" in body else "team_id"
    other = "team_id" if kind == "role" else "role"
    if other in body:
        raise bad("exactly one of role, team_id")
    spec = {"token": _nes, "day": is_day}
    spec[kind] = (lambda v: v in ("feed", "scanner")) if kind == "role" else _nes
    fields(body, spec)


def post_tokens(ctx, caller, params, body):
    st = ctx.state
    if "role" in body:
        ident, out = body["role"], {"role": body["role"], "day": body["day"]}
    else:
        if not st.has("teams", body["team_id"]):
            raise not_found("unknown team")
        ident, out = "team:" + body["team_id"], {"team_id": body["team_id"], "day": body["day"]}
    if st.has("tokens_seen", body["token"]):
        raise conflict("token_taken", "token is or was held")
    for t, who in st.items("tokens"):
        if who == ident:
            st.delete("tokens", t)
    st.put("tokens", body["token"], ident)
    st.put("tokens_seen", body["token"], 1)
    return 200, {"token": out}
