"""Shared API vocabulary: errors, validators and the route registry entry type."""
import re


class ApiError(Exception):
    def __init__(self, status, code, message=""):
        Exception.__init__(self, message or code)
        self.status, self.code, self.message = status, code, message or code


def bad(message="invalid request"):
    return ApiError(422, "validation_failed", message)


def not_found(message="not found"):
    return ApiError(404, "not_found", message)


def conflict(code, message=""):
    return ApiError(409, code, message)


def is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def is_day(v):
    return is_int(v) and v >= 0


def int_in(lo, hi):
    return lambda v: is_int(v) and lo <= v <= hi


def matches(rx):
    rx = re.compile(rx)
    return lambda v: isinstance(v, str) and rx.fullmatch(v) is not None


def fields(body, required, optional=()):
    """Check body is an object whose keys are exactly required (+ some optional).
    required/optional: dict name -> checker(value)->bool. Raises 422."""
    if not isinstance(body, dict):
        raise bad("body must be an object")
    opt = dict(optional) if optional else {}
    for k in body:
        if k not in required and k not in opt:
            raise bad("unknown field %r" % (k,))
    for k, chk in list(required.items()) + list(opt.items()):
        if k in body:
            if not chk(body[k]):
                raise bad("invalid %s" % k)
        elif k in required:
            raise bad("missing %s" % k)
    return body


class Route:
    """roles: subset of feed/scanner/team/ops.
    validate(ctx, params, body) -> None, raises ApiError(422); body is None for GET.
    handler(ctx, caller, params, body) -> (status, json body); None means 501.
    idempotent: needs Idempotency-Key. day: body['day'] is checked against stale_time and,
    on 200/201, raises the highest accepted day."""

    def __init__(self, method, pattern, roles, handler=None, validate=None, idempotent=False, day=False, late=0):
        self.method, self.pattern = method, pattern
        self.roles = frozenset(roles)
        self.handler, self.validate = handler, validate
        self.idempotent, self.day, self.late = idempotent, day, late
        self.segs = pattern.strip("/").split("/")
