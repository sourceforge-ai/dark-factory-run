"""POST /yanks (stage-2 "Yanked releases"; S13, S26).

State: collection "yanks" {key: {ecosystem, package, version (as released), day}} where key identifies
(ecosystem, package, same-version key) so every spelling of one version is the same yank.
"""
from . import catalog, versions
from .api import bad, conflict, fields, is_day
from .versions import ECOSYSTEMS


def _key(ecosystem, package, version_text):
    return "%s|%s|%r" % (ecosystem, package, versions.parse(ecosystem, version_text))


def _find_release(state, ecosystem, package, version_text):
    """The version text as released, or None. Uses catalog.find_release (item B) when present."""
    finder = getattr(catalog, "find_release", None)
    if finder is not None:
        return finder(state, ecosystem, package, version_text)
    if ecosystem != "plain":
        return None
    known = state.peek("releases", package) or {}
    want = versions.parse(ecosystem, version_text)
    for text in known:
        if versions.parse(ecosystem, text) == want:
            return text
    return None


def is_yanked(state, ecosystem, package, version_text):
    """True when that release (any spelling of the version) has been yanked."""
    try:
        return state.has("yanks", _key(ecosystem, package, version_text))
    except ValueError:
        return False


def yanked_keys(state):
    """Set of (ecosystem, package, parsed version key) of all yanked releases (for the planner)."""
    out = set()
    for _, y in state.items("yanks"):
        out.add((y["ecosystem"], y["package"], versions.parse(y["ecosystem"], y["version"])))
    return out


def validate_yank(ctx, params, body):
    fields(body, {"package": versions.valid_package, "version": lambda v: isinstance(v, str), "day": is_day},
           {"ecosystem": lambda v: isinstance(v, str) and v in ECOSYSTEMS})
    try:
        versions.parse(body.get("ecosystem", "plain"), body["version"])
    except ValueError:
        raise bad("invalid version")


def post_yank(ctx, caller, params, body):
    st = ctx.state
    eco, package = body.get("ecosystem", "plain"), body["package"]
    released = _find_release(st, eco, package, body["version"])
    if released is None:
        raise conflict("unknown_release", "that release does not exist")
    key = _key(eco, package, released)
    if st.has("yanks", key):
        raise conflict("already_yanked", "release already yanked")
    rec = {"ecosystem": eco, "package": package, "version": released, "day": body["day"]}
    st.put("yanks", key, rec)
    return 200, {"yank": rec}
