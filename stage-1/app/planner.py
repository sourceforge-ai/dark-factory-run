"""The patch planner: which upgrades go on a day's plan (spec sections 1, 10, 11 and 14).

`plan` is pure. The PLAN_STRATEGY environment variable selects the strategy: `schedule` (the
default) or `starting`, the section 14 policy every improvement is measured against.
"""
import functools
import os

HORIZON = 10        # days the schedule looks ahead: every weekly window falls inside it
BEYOND = 2          # days after the horizon that still count, so its last day is worth using
MAX_SCHEDULED = 800  # bounds the search; upgrades past it are ranked by weight alone
DAYS_TO_FIX = ((90, 7), (70, 30), (40, 90), (0, 180))      # section 9: severity floor, days
NEVER = float("-inf")


def plan(day, slots, deployments, exposures, releases, advisories):
    """The day's upgrades, [{"deployment_id", "package", "version"}]."""
    strategy = STRATEGIES[os.environ.get("PLAN_STRATEGY", "schedule")]
    return [{"deployment_id": deployment_id, "package": package, "version": version}
            for deployment_id, package, version
            in strategy(day, slots, deployments, exposures, releases, advisories)]


def starting(day, slots, deployments, exposures, releases, advisories):
    """The starting policy, exactly as section 14 states it."""
    ranked = sorted(
        (-deployments[e["deployment_id"]]["criticality"]
         * _weight(advisories[e["advisory_id"]], e["fix_by"], day),
         e["deployment_id"], e["advisory_id"], e["package"], e["version"])
        for e in exposures if day % 7 in deployments[e["deployment_id"]]["windows"])
    ordered = {p: sorted(versions, key=_numbers) for p, versions in releases.items()}
    chosen = {}
    for _, deployment_id, advisory_id, package, running in ranked:
        if len(chosen) >= slots:
            break
        if (deployment_id, package) in chosen:
            continue
        ranges = advisories[advisory_id]["ranges"]
        closing = next((v for v in ordered.get(package, ())
                        if _numbers(v) > _numbers(running) and not _inside(v, ranges)), None)
        if closing is not None:
            chosen[deployment_id, package] = closing
    return [(*pair, version) for pair, version in chosen.items()]


def schedule(day, slots, deployments, exposures, releases, advisories):
    """Give each exposed package its best version, assign those upgrades to the slots of the
    coming days so that the most weight is removed over them, and plan what falls on today."""
    values, versions = _upgrades(day, deployments, exposures, releases, advisories)
    today = sorted((u for u in values if values[u][0] != NEVER), key=lambda u: (-values[u][0], u))
    if len(today) > slots:
        order = sorted(values, key=lambda u: (-max(values[u]), u))
        first = _assign(values, order[:min(MAX_SCHEDULED, slots * HORIZON)], slots)[0]
        today.sort(key=lambda u: u not in first)    # stable: by weight within each half
    return [(*u, versions[u]) for u in today[:slots]]


def _upgrades(day, deployments, exposures, releases, advisories):
    """For each (deployment, package) with an exposure some release closes: the weight removed
    until the end of the schedule by upgrading on each day of the horizon (NEVER outside the
    windows), and the version to move to. That version leaves the least weight open, counting
    the exposures it would itself open; on a tie it is the newest, which later advisories are
    least likely to cover."""
    end = HORIZON + BEYOND
    by_package, candidates, remaining, best = {}, {}, {}, {}
    for advisory_id, advisory in advisories.items():
        by_package.setdefault(advisory["package"], []).append(advisory_id)

    def overdue_in(due):
        """Days until an exposure is overdue, from 0 (it is) to `end` (not within the schedule)."""
        return min(max(0, due - day + 1), end)

    def left(advisory_id, late):
        """Weight, per criticality, still to come from each day of the horizon on."""
        if (advisory_id, late) not in remaining:
            unit = _weight(advisories[advisory_id], day, day)
            remaining[advisory_id, late] = [unit * (end - t + 4 * (end - max(t, late)))
                                            for t in range(HORIZON)]
        return remaining[advisory_id, late]

    def versions_of(package):
        """The newest version for each distinct set of advisories that cover it."""
        if package not in candidates:
            newest = {}
            for v in sorted(releases.get(package, ()), key=_numbers):
                newest[frozenset(a for a in by_package.get(package, ())
                                 if _inside(v, advisories[a]["ranges"]))] = v
            candidates[package] = [(_numbers(v), v, covered) for covered, v in newest.items()]
        return candidates[package]

    def choose(package, running, held):
        now = {a: left(a, late) for a, late in held}
        found = None
        for numbers, v, covered in versions_of(package):
            if numbers <= _numbers(running) or covered.issuperset(now):
                continue
            opened = [left(a, overdue_in(day + _days_to_fix(advisories[a]["severity"])))
                      for a in covered if a not in now]
            closed = [now[a] for a in now if a not in covered]
            net = sum(row[0] for row in closed) - sum(row[0] for row in opened)
            if found is None or (net, numbers) > found[0]:
                found = (net, numbers), v, closed, opened
        if found is None:
            return None
        _, v, closed, opened = found
        return v, [sum(row[t] for row in closed) - sum(row[t] for row in opened)
                   for t in range(HORIZON)]

    held_by = {}
    for e in exposures:
        held_by.setdefault((e["deployment_id"], e["package"], e["version"]), []).append(
            (e["advisory_id"], overdue_in(e["fix_by"])))
    values, versions = {}, {}
    for (deployment_id, package, running), held in held_by.items():
        same = (package, running, tuple(held))
        if same not in best:
            best[same] = choose(*same)
        if best[same] is not None:
            version, removed = best[same]
            criticality = deployments[deployment_id]["criticality"]
            windows = deployments[deployment_id]["windows"]
            versions[deployment_id, package] = version
            values[deployment_id, package] = [
                criticality * removed[t] if (day + t) % 7 in windows else NEVER
                for t in range(HORIZON)]
    return values, versions


def _assign(values, order, slots):
    """Assign upgrades to days, at most `slots` a day, for the greatest total value. Each one in
    turn takes the best chain of moves: it enters a day, pushing an upgrade there to another day,
    and so on until a day has room or an upgrade is dropped. Returns the upgrades of each day."""
    dropped = HORIZON                            # a last "day" with room for all, worth nothing
    days = [{} for _ in range(HORIZON)]          # dicts as ordered sets, so ties are stable
    moves = [None] * HORIZON     # for a full day: per other day, the best (gain, upgrade) to move
    for new in order:
        gain, via = values[new] + [0], [None] * (HORIZON + 1)
        queue = [t for t in range(HORIZON) if gain[t] != NEVER]
        while queue:
            a = queue.pop(0)
            if len(days[a]) < slots:
                continue
            for b, (step, _) in enumerate(moves[a]):
                if gain[a] + step > gain[b]:
                    gain[b], via[b] = gain[a] + step, a
                    if b != dropped and b not in queue:
                        queue.append(b)
        end = max((b for b in range(HORIZON + 1) if b == dropped or len(days[b]) < slots),
                  key=gain.__getitem__)
        if end == dropped and via[end] is None:
            continue
        changed = set()
        while via[end] is not None:
            a = via[end]
            moved = moves[a][end][1]
            del days[a][moved]
            if end != dropped:
                days[end][moved] = True
            changed |= {a, end}
            end = a
        days[end][new] = True
        for a in (changed | {end}) - {dropped}:
            if len(days[a]) == slots:
                moves[a] = _moves(values, days[a], a)
    return days


def _moves(values, held, a):
    """For each other day, and for dropping, the best (gain, upgrade) of moving one of `held`
    there from day `a`."""
    best = [(NEVER, None)] * (HORIZON + 1)
    for upgrade in held:
        row = values[upgrade]
        for b in range(HORIZON):
            if row[b] - row[a] > best[b][0] and b != a:
                best[b] = (row[b] - row[a], upgrade)
        if -row[a] > best[HORIZON][0]:
            best[HORIZON] = (-row[a], upgrade)
    return best


def _weight(advisory, due, day):
    """Section 11's weight for a deployment of criticality 1."""
    exploited = advisory["exploited_day"] is not None and advisory["exploited_day"] <= day
    return advisory["severity"] * (10 if exploited else 1) * (5 if day > due else 1)


def _days_to_fix(severity):
    return next(days for floor, days in DAYS_TO_FIX if severity >= floor)


@functools.lru_cache(maxsize=10_000)
def _numbers(version):
    return tuple(map(int, version.split(".")))


def _inside(version, ranges):
    at = _numbers(version)
    return any((r["introduced"] is None or at >= _numbers(r["introduced"]))
               and (r["fixed"] is None or at < _numbers(r["fixed"])) for r in ranges)


STRATEGIES = {"schedule": schedule, "starting": starting}
