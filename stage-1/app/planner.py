"""W4: the patch planner (spec sections 1, 10, 11, 14).

plan(day, slots, deployments, exposures, releases, advisories) -> [{"deployment_id","package","version"}]

Pure: it reads its arguments and returns a new list.

Two strategies, selected by the PLANNER_STRATEGY environment variable or the `strategy`
argument ("better" is the default, "baseline" is the section-14 policy exactly):

baseline  Rank the open exposures by their weight on the plan day (ties: lower deployment_id,
          then lower advisory_id) and, for each in turn, give its (deployment, package) an
          upgrade to the oldest released newer version outside every range of that advisory.

better    The unit of choice is a (deployment, package) pair, because one upgrade closes every
          open exposure on the pair whose ranges the new version leaves, and every pair costs
          one slot. For each pair it picks the released newer version with the best net gain
          (weight closed minus weight of exposures the version would newly open by landing
          inside another advisory's range, each counted until the deployment's next window,
          with the x5 overdue step and the x10 exploited factor), then it fills the slots with
          the pairs of highest net gain. Versions that are inside exactly the same advisories
          have the same effect today, so it takes the oldest of them (the smallest move). Pairs are independent and cost one slot each, so this
          is optimal for the day.

Both strategies make exactly min(slots, closable pairs) upgrades, each closing at least one
open exposure (spec rules 3 and 4).
"""
import os
from bisect import bisect_right

DEFAULT_STRATEGY = "better"
MAX_SIGNATURES = 64          # bound on candidate versions per package for huge worlds
HORIZON = 7                  # days a decision is valued over; None = until the next window
WORK_BUDGET = 4000000        # rough inner-loop budget before the candidate set is trimmed


def _ver(v):
    a, b, c = v.split(".")
    return (int(a), int(b), int(c))


def _inside(v, ranges):
    for lo, hi in ranges:
        if (lo is None or v >= lo) and (hi is None or v < hi):
            return True
    return False


def _parse_ranges(ranges):
    return [(None if r["introduced"] is None else _ver(r["introduced"]),
             None if r["fixed"] is None else _ver(r["fixed"])) for r in ranges]


def _weight(crit, severity, exploited_day, day, fix_by):
    w = crit * severity
    if exploited_day is not None and exploited_day <= day:
        w *= 10
    if day > fix_by:
        w *= 5
    return w


def plan(day, slots, deployments, exposures, releases, advisories, strategy=None):
    strategy = strategy or os.environ.get("PLANNER_STRATEGY") or DEFAULT_STRATEGY
    if slots <= 0:
        return []
    if strategy == "baseline":
        return plan_baseline(day, slots, deployments, exposures, releases, advisories)
    return plan_better(day, slots, deployments, exposures, releases, advisories)


# --------------------------------------------------------------------------- baseline

def plan_baseline(day, slots, deployments, exposures, releases, advisories):
    parsed = {}
    sorted_rel = {}

    def ranges_of(aid):
        if aid not in parsed:
            parsed[aid] = _parse_ranges(advisories[aid]["ranges"])
        return parsed[aid]

    def newer_than(pkg, cur):
        key = (pkg, cur)
        if key not in sorted_rel:
            c = _ver(cur)
            sorted_rel[key] = sorted((_ver(v), v) for v in releases.get(pkg, ()) if _ver(v) > c)
        return sorted_rel[key]

    cands = []
    for e in exposures:
        d = deployments[e["deployment_id"]]
        if day % 7 not in d["windows"]:
            continue
        a = advisories[e["advisory_id"]]
        cur = d["packages"].get(e["package"])
        if cur is None:
            continue
        rs = ranges_of(e["advisory_id"])
        closer = next((v for t, v in newer_than(e["package"], cur) if not _inside(t, rs)), None)
        if closer is None:
            continue
        w = _weight(d["criticality"], a["severity"], a["exploited_day"], day, e["fix_by"])
        cands.append((-w, e["deployment_id"], e["advisory_id"], e["package"], closer))
    cands.sort()
    out, used = [], set()
    for _, did, aid, pkg, closer in cands:
        if len(out) >= slots:
            break
        if (did, pkg) in used:
            continue
        used.add((did, pkg))
        out.append({"deployment_id": did, "package": pkg, "version": closer})
    return out


# --------------------------------------------------------------------------- better

def _gap_to_next_window(day, windows):
    """Days until the deployment's next window after `day` (1..7)."""
    today = day % 7
    return min(((w - today) % 7) or 7 for w in windows)


class _Package:
    """Per package: released versions grouped by the set of advisories that contain them."""

    def __init__(self, pkg, rel, adv_ids, parsed):
        self.versions = sorted({(_ver(v), v) for v in rel})
        sig = {}
        for t, v in self.versions:
            s = tuple(i for i, aid in enumerate(adv_ids) if _inside(t, parsed[aid]))
            sig.setdefault(s, []).append((t, v))     # versions ascend inside each group
        self.adv_ids = adv_ids
        # (newest version of the group, advisories containing it, all its versions), newest group first
        self.groups = sorted(((m[-1][0], s, m) for s, m in sig.items()), reverse=True)
        self.index = {aid: i for i, aid in enumerate(adv_ids)}


def plan_better(day, slots, deployments, exposures, releases, advisories):
    # open exposures grouped by (deployment, package), only inside the plan day's window
    pairs = {}
    for e in exposures:
        d = deployments.get(e["deployment_id"])
        if d is None or day % 7 not in d["windows"]:
            continue
        if d["packages"].get(e["package"]) is None:
            continue
        pairs.setdefault((e["deployment_id"], e["package"]), []).append(e)
    if not pairs:
        return []

    parsed = {aid: _parse_ranges(a["ranges"]) for aid, a in advisories.items()}
    by_pkg = {}
    for aid in sorted(advisories):
        by_pkg.setdefault(advisories[aid]["package"], []).append(aid)
    pkg_info = {}
    gap_cache = {}

    work = 0
    scored = []
    for (did, pkg), exps in pairs.items():
        info = pkg_info.get(pkg)
        if info is None:
            info = pkg_info[pkg] = _Package(pkg, releases.get(pkg, ()), by_pkg.get(pkg, []), parsed)
        d = deployments[did]
        cur = _ver(d["packages"][pkg])
        crit = d["criticality"]
        wins = tuple(d["windows"])
        g = HORIZON or gap_cache.get(wins)
        if g is None:
            g = gap_cache[wins] = _gap_to_next_window(day, wins)

        # cost[i]: weight over the next g days attributable to advisory i if the version is inside it
        open_idx = {}
        for e in exps:
            i = info.index.get(e["advisory_id"])
            if i is not None:
                open_idx[i] = e
        costs = {}
        for i, aid in enumerate(info.adv_ids):
            a = advisories[aid]
            w1 = crit * a["severity"]
            if a["exploited_day"] is not None and a["exploited_day"] <= day:
                w1 *= 10
            e = open_idx.get(i)
            if e is None:
                costs[i] = w1 * g         # would be a new exposure: fix_by >= day + 7
            else:
                over = max(0, min(g, day + g - 1 - max(e["fix_by"], day - 1)))
                costs[i] = w1 * (g + 4 * over)
        w_open = sum(costs[i] for i in open_idx)

        groups = info.groups
        if work > WORK_BUDGET and len(groups) > MAX_SIGNATURES:
            groups = groups[:MAX_SIGNATURES]
        best = None
        for t, s, members in groups:
            if t <= cur:
                break                                   # newest first: the rest are older
            work += len(s) + 1
            if all(i in s for i in open_idx):
                continue                                # closes nothing on this pair
            net = w_open - sum(costs[i] for i in s)
            if best is None or net > best[0]:
                v = members[bisect_right(members, (cur, ""))][1]   # least move among equals
                best = (net, v)
        if best is not None:
            scored.append((-best[0], did, pkg, best[1]))

    scored.sort()
    return [{"deployment_id": did, "package": pkg, "version": v} for _, did, pkg, v in scored[:slots]]
