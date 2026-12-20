"""Versions, ranges and names (spec section 3)."""
import functools
import re

NUMBER = "(0|[1-9][0-9]{0,8})"
VERSION = re.compile(rf"{NUMBER}\.{NUMBER}\.{NUMBER}")
PACKAGE_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def parse_version(s):
    """`MAJOR.MINOR.PATCH` as three comparable numbers; ValueError for anything else."""
    if not isinstance(s, str):
        raise ValueError("a version is a string")
    return _numbers(s)


@functools.lru_cache(maxsize=10_000)
def _numbers(s):
    found = VERSION.fullmatch(s)
    if not found:
        raise ValueError("a version is MAJOR.MINOR.PATCH")
    return tuple(map(int, found.groups()))


def in_range(v, r):
    """Whether version `v` is inside range `r`: from `introduced` on, before `fixed`."""
    at = parse_version(v)
    return ((r["introduced"] is None or at >= parse_version(r["introduced"]))
            and (r["fixed"] is None or at < parse_version(r["fixed"])))


def valid_range(r):
    """Whether `r` is a well-formed range whose `introduced` is older than its `fixed`."""
    if not isinstance(r, dict) or set(r) != {"introduced", "fixed"}:
        return False
    try:
        ends = [parse_version(end) for end in (r["introduced"], r["fixed"]) if end is not None]
    except ValueError:
        return False
    return len(ends) < 2 or ends[0] < ends[1]


def valid_package_name(s):
    return isinstance(s, str) and PACKAGE_NAME.fullmatch(s) is not None


def valid_id(s):
    return isinstance(s, str) and ID.fullmatch(s) is not None
