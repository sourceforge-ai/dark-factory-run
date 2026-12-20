"""Strict request validation helpers (no third-party code)."""
import re

from app.core import invalid

_VERSION = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
_PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def is_int(x):
    return isinstance(x, int) and not isinstance(x, bool)


def is_day(x):
    return is_int(x) and x >= 0


def is_version(s):
    return isinstance(s, str) and _VERSION.fullmatch(s) is not None


def is_package(s):
    return isinstance(s, str) and _PACKAGE.fullmatch(s) is not None


def is_id(s):
    return isinstance(s, str) and _ID.fullmatch(s) is not None


def fields(obj, required, optional=()):
    """obj must be a dict whose keys are exactly `required` plus some of `optional`."""
    if not isinstance(obj, dict):
        raise invalid("an object is required")
    for k in required:
        if k not in obj:
            raise invalid("missing field %s" % k)
    for k in obj:
        if k not in required and k not in optional:
            raise invalid("unknown field %s" % k)
    return obj


def need(cond, msg="invalid value"):
    if not cond:
        raise invalid(msg)


def valid_key(key):
    """Idempotency-Key: 1..200 printable ASCII (0x20-0x7E)."""
    return (isinstance(key, str) and 1 <= len(key) <= 200
            and all(0x20 <= ord(c) <= 0x7E for c in key))
