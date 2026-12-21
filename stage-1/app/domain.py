"""Route registry. ROUTES = {(method, path_pattern): Route}.

Plug in a feature by replacing handler=None / validate=None on its line (W2: releases,
advisories, scans, deployments, changes; W3: exposures, summary; W4: plans).
Handler: handler(ctx, caller, params, body) -> (status, json_body); raise ApiError for errors.
Mutate only through ctx.state.put/delete; ctx.query (dict name -> [values]) for GET.
The server checks token, role, path ids (deployment_id in "deployments", advisory_id in
"advisories", team-scoped), calls validate, then Idempotency-Key, stale_time, handler.
"""
from .api import Route
from . import admin, exposures

FEED, SCANNER, TEAM, OPS = "feed", "scanner", "team", "ops"

ROUTES = {}


def add(method, pattern, roles, handler=None, validate=None, idempotent=False, day=False):
    ROUTES[(method, pattern)] = Route(method, pattern, roles, handler, validate, idempotent, day)


add("POST", "/releases", {FEED}, idempotent=True, day=True)
add("POST", "/advisories", {FEED}, idempotent=True, day=True)
add("GET", "/advisories/{advisory_id}", {OPS})
add("POST", "/advisories/{advisory_id}/exploited", {FEED}, idempotent=True, day=True)
add("POST", "/deployments/{deployment_id}/scans", {SCANNER}, idempotent=True, day=True)
add("GET", "/deployments/{deployment_id}", {TEAM, OPS})
add("POST", "/deployments/{deployment_id}/changes", {OPS}, idempotent=True, day=True)
add("POST", "/tokens", {OPS}, admin.post_tokens, admin.validate_token, idempotent=True, day=True)
add("GET", "/exposures", {TEAM, OPS}, exposures.get_list, exposures.validate_list)
add("GET", "/summary", {OPS}, exposures.get_summary)
add("POST", "/plans", {OPS}, idempotent=True, day=True)
