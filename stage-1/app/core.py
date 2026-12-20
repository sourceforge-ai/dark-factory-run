"""Shared types: API errors, route description, request context."""
import re


class ApiError(Exception):
    def __init__(self, status, code, message=""):
        Exception.__init__(self, message or code)
        self.status = status
        self.code = code
        self.message = message or code


def not_found(msg="not found"):
    return ApiError(404, "not_found", msg)


def invalid(msg="invalid request"):
    return ApiError(422, "validation_failed", msg)


class Route:
    """One endpoint.

    roles   subset of {"feed", "scanner", "ops", "team"}
    keyed   True for the POSTs that need an Idempotency-Key (all of them carry "day" in the body)
    check   check(ctx) -> None or raises ApiError(404): ids in the path (and team ownership)
    validate validate(ctx, body) -> data (body is the parsed JSON object for POST, None for GET;
            for GET read ctx.query). Raises ApiError(422).
    execute execute(ctx, data) -> (status, payload). Raise ApiError for state errors *before*
            changing anything. Mutate ctx.state directly; it is journaled by replaying the request.
            Must be deterministic: depend only on ctx.state, ctx.params, ctx.identity and data.
    restore optional restore(ctx, data, status, payload): on journal replay (restart) a 200/201
            request is not re-executed; this applies its effect from the journaled response
            (e.g. record a plan without recomputing it). Without it, execute is run again.
    """

    def __init__(self, method, pattern, roles, execute, validate=None, check=None, keyed=False, restore=None):
        self.method = method
        self.regex = re.compile(pattern + r"\Z")
        self.roles = set(roles)
        self.execute = execute
        self.validate = validate
        self.check = check
        self.keyed = keyed
        self.restore = restore


class Ctx:
    def __init__(self, state, params, query, identity):
        self.state = state          # the whole service state: a plain JSON-serialisable dict
        self.params = params        # path parameters
        self.query = query          # dict name -> list of values (GET)
        self.identity = identity    # "feed" | "scanner" | "ops" | "team:<team_id>"

    @property
    def role(self):
        return self.identity.split(":", 1)[0]

    @property
    def team_id(self):
        return self.identity.split(":", 1)[1] if self.identity.startswith("team:") else None
