"""Versions and ranges (spec section 3). Pure functions, stdlib only."""
import re

_VERSION = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def parse(text):
    """'1.2.3' -> (1, 2, 3); None when text is not a valid version (strings only, ASCII digits)."""
    if not isinstance(text, str):
        return None
    m = _VERSION.fullmatch(text)
    return tuple(int(g) for g in m.groups()) if m else None


def valid_package(name):
    return isinstance(name, str) and PACKAGE_RE.fullmatch(name) is not None


def valid_id(value):
    return isinstance(value, str) and ID_RE.fullmatch(value) is not None


def parse_range(rng):
    """{'introduced','fixed'} -> (introduced_tuple|None, fixed_tuple|None), or None when invalid.

    Both keys are required, nothing else is allowed; when both are versions introduced < fixed."""
    if not isinstance(rng, dict) or set(rng) != {"introduced", "fixed"}:
        return None
    bounds = []
    for key in ("introduced", "fixed"):
        value = rng[key]
        if value is None:
            bounds.append(None)
        else:
            parsed = parse(value)
            if parsed is None:
                return None
            bounds.append(parsed)
    lo, hi = bounds
    if lo is not None and hi is not None and not lo < hi:
        return None
    return lo, hi


def in_range(version, parsed_range):
    """version is a tuple; parsed_range as returned by parse_range."""
    lo, hi = parsed_range
    return (lo is None or version >= lo) and (hi is None or version < hi)


def in_any(version, parsed_ranges):
    return any(in_range(version, r) for r in parsed_ranges)
