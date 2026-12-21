"""Versions in four ecosystems (stage-2 spec "Ecosystems"/"Versions") and ranges. Pure stdlib.

New API:   parse(ecosystem, text) -> comparable key (ValueError when invalid); compare, same, in_range,
           parse_range_in(ecosystem, range) -> (lo_key|None, hi_key|None) or None, in_any(key, ranges).
Old (stage-1) shim, kept until the ecosystem plumbing lands: parse(text) -> plain tuple or None;
           parse_range(range) (plain), in_range(tuple, parsed_range) with two arguments.
Keys of the same version are equal, and keys order like the ecosystem's version order.
"""
import re
from functools import lru_cache

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
MAX_LEN = 64

PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")

_N = r"(?:0|[1-9][0-9]{0,8})"
_PLAIN = re.compile(r"(%s)\.(%s)\.(%s)" % (_N, _N, _N))
_NUM = re.compile(_N)
_WREN = re.compile(r"(%s)\.(%s)\.(%s)(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?" % (_N, _N, _N))
_HERON = re.compile(r"(?:(%s)!)?(%s(?:\.%s){0,4})(?:(a|b|rc)(%s)|\.(post|dev)(%s))?" % (_N, _N, _N, _N, _N))
_CRANE_UP = re.compile(r"[0-9][0-9A-Za-z.+~]*")
_CRANE_REV = re.compile(r"[0-9A-Za-z.+~]+")
_CRANE_RUNS = re.compile(r"([^0-9]*)([0-9]*)")
_TOO_LONG_RUN = re.compile(r"[0-9]{10}")

_SUFFIX_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, "": 4, "post": 5}


def _bad(text):
    return ValueError("not a valid version: %r" % (text,))


def _plain(text):
    m = _PLAIN.fullmatch(text)
    if not m:
        raise _bad(text)
    return tuple(int(g) for g in m.groups())


def _wren(text):
    m = _WREN.fullmatch(text)
    if not m:
        raise _bad(text)
    core = tuple(int(g) for g in m.groups()[:3])
    pre, build = m.group(4), m.group(5)
    if build is not None and "" in build.split("."):
        raise _bad(text)
    if pre is None:
        return core + ((1,),)
    ids = pre.split(".")
    key = [0]
    for ident in ids:
        if ident == "":
            raise _bad(text)
        if ident.isascii() and ident.isdigit():
            if not _NUM.fullmatch(ident):
                raise _bad(text)
            key.append((1, int(ident), ""))
        else:
            key.append((0, 0, ident))
    return core + (tuple(key),)


def _heron(text):
    m = _HERON.fullmatch(text)
    if not m:
        raise _bad(text)
    epoch = int(m.group(1)) if m.group(1) is not None else 0
    release = [int(x) for x in m.group(2).split(".")]
    while release and release[-1] == 0:
        release.pop()
    if m.group(3):
        suffix = (_SUFFIX_RANK[m.group(3)], int(m.group(4)))
    elif m.group(5):
        suffix = (_SUFFIX_RANK[m.group(5)], int(m.group(6)))
    else:
        suffix = (_SUFFIX_RANK[""], 0)
    return (epoch, tuple(release), suffix)


def _weight(ch):
    if ch == "~":
        return 0
    if ch == ".":
        return 200
    if ch == "+":
        return 201
    return 2 + ord(ch)  # letters; digits never occur in a non-digit run


_END = ((1,), 0)  # a missing pair compares as an empty non-digit run and 0


def _crane_part(text):
    if _TOO_LONG_RUN.search(text):
        raise _bad(text)
    pairs = []
    pos = 0
    while pos < len(text):
        m = _CRANE_RUNS.match(text, pos)
        nd, d = m.group(1), m.group(2)
        pairs.append((tuple(_weight(c) for c in nd) + (1,), int(d) if d else 0))
        pos = m.end()
    pairs.append(_END)
    return tuple(pairs)


def _crane(text):
    epoch = 0
    if ":" in text:
        e, _, text2 = text.partition(":")
        if not _NUM.fullmatch(e):
            raise _bad(text)
        epoch, rest = int(e), text2
    else:
        rest = text
    upstream, sep, revision = rest.rpartition("-")
    if not sep:
        upstream, revision = rest, "0"
    if not _CRANE_UP.fullmatch(upstream) or not _CRANE_REV.fullmatch(revision):
        raise _bad(text)
    return (epoch, _crane_part(upstream), _crane_part(revision))


_PARSERS = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}


@lru_cache(maxsize=65536)
def _cached(ecosystem, text):
    return _PARSERS[ecosystem](text)


def _parse_in(ecosystem, text):
    if not isinstance(ecosystem, str) or ecosystem not in _PARSERS:
        raise ValueError("unknown ecosystem: %r" % (ecosystem,))
    if not isinstance(text, str) or len(text) > MAX_LEN:
        raise _bad(text)
    return _cached(ecosystem, text)


_UNSET = object()


def parse(ecosystem, text=_UNSET):
    """parse(ecosystem, text) -> key, ValueError if invalid.  parse(text) (stage-1 shim) -> plain key or None."""
    if text is _UNSET:
        try:
            return _parse_in("plain", ecosystem)
        except ValueError:
            return None
    return _parse_in(ecosystem, text)


def compare(ecosystem, a, b):
    ka, kb = _parse_in(ecosystem, a), _parse_in(ecosystem, b)
    return (ka > kb) - (ka < kb)


def same(ecosystem, a, b):
    return compare(ecosystem, a, b) == 0


def parse_range_in(ecosystem, rng):
    """{'introduced','fixed'} in the ecosystem -> (lo_key|None, hi_key|None), or None when invalid
    (bad keys, bad versions, or introduced not strictly older than fixed)."""
    if not isinstance(rng, dict) or set(rng) != {"introduced", "fixed"}:
        return None
    bounds = []
    try:
        for key in ("introduced", "fixed"):
            bounds.append(None if rng[key] is None else _parse_in(ecosystem, rng[key]))
    except ValueError:
        return None
    lo, hi = bounds
    if lo is not None and hi is not None and not lo < hi:
        return None
    return lo, hi


def _inside(key, parsed_range):
    lo, hi = parsed_range
    return (lo is None or key >= lo) and (hi is None or key < hi)


def in_range(*args):
    """in_range(ecosystem, version_text, range_dict) -> bool (ValueError on invalid input);
    stage-1 shim: in_range(version_key, parsed_range)."""
    if len(args) == 2:
        return _inside(*args)
    ecosystem, text, rng = args
    parsed = parse_range_in(ecosystem, rng)
    if parsed is None:
        raise ValueError("invalid range: %r" % (rng,))
    return _inside(_parse_in(ecosystem, text), parsed)


def in_any(key, parsed_ranges):
    return any(_inside(key, r) for r in parsed_ranges)


# stage-1 plain helpers (shim names) ---------------------------------------------------------------
def parse_plain(text):
    return parse(text)


def parse_range(rng):
    return parse_range_in("plain", rng)


in_range_plain = _inside


def valid_package(name):
    return isinstance(name, str) and PACKAGE_RE.fullmatch(name) is not None


def valid_id(value):
    return isinstance(value, str) and ID_RE.fullmatch(value) is not None
