"""Handlers owned by W1: releases and tokens. Domain routes live in app/routes.py (W4)."""
from app.core import ApiError, Route, invalid
from app.validate import fields, is_day, is_id, is_package, is_version, need


# --- POST /releases (feed) ---------------------------------------------------------------
def releases_validate(ctx, body):
    fields(body, ("package", "version", "day"))
    need(is_package(body["package"]), "bad package")
    need(is_version(body["version"]), "bad version")
    need(is_day(body["day"]), "bad day")
    return body


def releases_execute(ctx, d):
    versions = ctx.state["releases"].get(d["package"], {})
    if d["version"] in versions:
        raise ApiError(409, "already_released", "that package and version are already released")
    ctx.state["releases"].setdefault(d["package"], {})[d["version"]] = d["day"]
    return 201, {"release": {"package": d["package"], "version": d["version"], "day": d["day"]}}


# --- POST /tokens (ops) ------------------------------------------------------------------
def tokens_validate(ctx, body):
    need(isinstance(body, dict), "an object is required")
    if "team_id" in body:
        fields(body, ("team_id", "token", "day"))
        need(is_id(body["team_id"]), "bad team_id")
    else:
        fields(body, ("role", "token", "day"))
        need(body["role"] in ("feed", "scanner"), "role must be feed or scanner")
    need(isinstance(body["token"], str) and body["token"] != "", "bad token")
    need(is_day(body["day"]), "bad day")
    return body


def tokens_execute(ctx, d):
    st = ctx.state
    if "team_id" in d:
        if d["team_id"] not in st["teams"]:
            raise ApiError(404, "not_found", "unknown team")
        identity = "team:" + d["team_id"]
        out = {"team_id": d["team_id"], "day": d["day"]}
    else:
        identity = d["role"]
        out = {"role": d["role"], "day": d["day"]}
    if d["token"] in st["ever"]:
        raise ApiError(409, "token_taken", "that token is or was held by a caller")
    old = st["identity_token"].get(identity)
    if old is not None:
        st["tokens"].pop(old, None)
    st["tokens"][d["token"]] = identity
    st["ever"][d["token"]] = True
    st["identity_token"][identity] = d["token"]
    return 200, {"token": out}


ROUTES = [
    Route("POST", r"/releases", {"feed"}, releases_execute, validate=releases_validate, keyed=True),
    Route("POST", r"/tokens", {"ops"}, tokens_execute, validate=tokens_validate, keyed=True),
]
