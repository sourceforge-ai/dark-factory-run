"""Route registry. ROUTES = {(method, path_pattern): Route}.

Plug in a feature by replacing handler=None / validate=None on its line (W2: releases,
advisories, scans, deployments, changes; W3: exposures, summary; W4: plans).
Handler: handler(ctx, caller, params, body) -> (status, json_body); raise ApiError for errors.
Mutate only through ctx.state.put/delete; ctx.query (dict name -> [values]) for GET.
The server checks token, role, path ids (deployment_id in "deployments", advisory_id in
"advisories", team-scoped), calls validate, then Idempotency-Key, stale_time, handler.
"""
from .api import Route
from . import acceptances, admin, catalog as c, exposures, plans, yanks, freezes, history

FEED, SCANNER, TEAM, OPS = "feed", "scanner", "team", "ops"

ROUTES = {}


def add(method, pattern, roles, handler=None, validate=None, idempotent=False, day=False, late=0):
    ROUTES[(method, pattern)] = Route(method, pattern, roles, handler, validate, idempotent, day, late)


add("POST", "/releases", {FEED}, c.post_release, c.validate_release, idempotent=True, day=True)
add("POST", "/advisories", {FEED}, c.post_advisory, c.validate_advisory, idempotent=True, day=True)
add("GET", "/advisories/{advisory_id}", {OPS}, c.get_advisory)
add("POST", "/advisories/{advisory_id}/exploited", {FEED}, c.post_exploited, c.validate_exploited, idempotent=True, day=True)
add("POST", "/advisories/{advisory_id}/amendments", {FEED}, c.post_amendment, c.validate_amendment, idempotent=True, day=True)
add("POST", "/advisories/{advisory_id}/withdrawal", {FEED}, c.post_withdrawal, c.validate_day_only, idempotent=True, day=True)
add("POST", "/deployments/{deployment_id}/scans", {SCANNER}, c.post_scan, c.validate_scan, idempotent=True, day=True, late=14)
add("GET", "/deployments/{deployment_id}", {TEAM, OPS}, c.get_deployment, history.validate_as_of_only)
add("POST", "/deployments/{deployment_id}/changes", {OPS}, c.post_change, c.validate_change, idempotent=True, day=True)
add("POST", "/tokens", {OPS}, admin.post_tokens, admin.validate_token, idempotent=True, day=True)
add("GET", "/exposures", {TEAM, OPS}, exposures.get_list, exposures.validate_list)
add("GET", "/summary", {OPS}, exposures.get_summary, history.validate_read)
add("POST", "/plans", {OPS}, plans.post_plan, plans.validate_plan, idempotent=True, day=True)
add("POST", "/yanks", {FEED}, yanks.post_yank, yanks.validate_yank, idempotent=True, day=True)
add("POST", "/freezes", {TEAM, OPS}, freezes.post_freeze, freezes.validate_freeze, idempotent=True, day=True)
add("POST", "/acceptances", {TEAM, OPS}, acceptances.post_acceptance, acceptances.validate_acceptance, idempotent=True, day=True)
