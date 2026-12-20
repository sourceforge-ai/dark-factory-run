"""Strict request validation helpers (no third-party code)."""
from app.core import invalid
from app.versions import parse_version, valid_id as is_id, valid_package_name as is_package


def is_int(x):
    return isinstance(x, int) and not isinstance(x, bool)


def is_day(x):
    return is_int(x) and x >= 0


def is_version(s):
    try:
        return bool(parse_version(s))
    except ValueError:
        return False


def is_criticality(x):
    return is_int(x) and 1 <= x <= 5


def is_windows(x):
    return (isinstance(x, list) and len(x) > 0 and all(is_int(d) and 0 <= d <= 6 for d in x)
            and len(set(x)) == len(x))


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
