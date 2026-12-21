"""Item C: the patch planner for stage 2 (spec "Plans", "Yanked releases", "Freezes", "A starting policy").

plan(day, slots, deployments, exposures, releases, advisories, yanked=frozenset(), frozen=frozenset(),
     strategy=None) -> [{"deployment_id", "ecosystem", "package", "version"}]

Pure.  A package is KEY = (ecosystem, name).  deployments {id: {criticality, windows, packages: {KEY: text}}};
exposures = the open section-9 dicts (with ecosystem and package); releases {KEY: [text, ...]};
advisories {id: {ecosystem, package, ranges, severity, exploited_day}}; yanked = {(ecosystem, package, text)};
frozen = {deployment id} frozen on `day`.  Versions compare in the ecosystem's order (app.versions);
an upgrade names the release text as released.

Slots: the upgrades of one wren/heron/crane package to the same version share one slot; every plain
upgrade takes a slot of its own.

Strategies (PLANNER_STRATEGY or `strategy`; "better" is the default):

baseline  The "starting policy": rank open exposures by weight on the plan day (ties lower deployment_id,
          then advisory_id), and for each give its (deployment, package) the oldest usable version that
          closes it and still fits the slots.

better    Choose which slots to open and which version each opens.  A (deployment, package) pair is
          served by one version; its value is the weight closed minus the weight of exposures the version
          would newly open (landing inside another advisory's range), each valued over a 7-day horizon
          with the x10 exploited factor and the x5 overdue step.  A slot is a (package, version) for
          wren/heron/crane (any number of deployments) or one pair for plain.  Slots are opened greedily by
          marginal gain (facility-location greedy: the gain of a slot is the improvement it gives the pairs
          that can use it over what they already have), then spare slots are filled so rule 4 holds.
          Versions with the same effect are told apart by taking the oldest one (smallest move), except that
          a shared slot takes the oldest version every deployment of the package can reach, so they can
          share it.  The result is compared with the baseline's plan on the same value and the better of
          the two is returned.
"""
import heapq
import os
from bisect import bisect_left, bisect_right

from . import versions

DEFAULT_STRATEGY = "better"
HORIZON = 7
PRUNE_ABOVE = 60000          # class x pair evaluations above which dominated classes are dropped


def plan(day, slots, deployments, exposures, releases, advisories, yanked=frozenset(), frozen=frozenset(),
         strategy=None):
    strategy = strategy or os.environ.get("PLANNER_STRATEGY") or DEFAULT_STRATEGY
    if slots <= 0:
        return []
    ctx = _Context(day, deployments, exposures, releases, advisories, yanked, frozen)
    if not ctx.pairs:
        return []
    base = ctx.baseline(slots)
    if strategy == "baseline":
        return _out(base)
    mine = ctx.better(slots)
    if ctx.plan_value(base) > ctx.plan_value(mine):
        return _out(base)
    return _out(mine)


def _out(assign):
    """assign: [(deployment_id, (eco, name), text)] -> plan dicts in a deterministic order."""
    return [{"deployment_id": d, "ecosystem": k[0], "package": k[1], "version": t}
            for d, k, t in sorted(assign, key=lambda a: (a[0], a[1]))]


class _Package:
    """Usable (released, not yanked) distinct versions of one package and the advisories on it."""

    def __init__(self, key, texts, yanked, adv_ids, advisories, day):
        eco, name = key
        self.key = key
        self.adv_ids = adv_ids
        self.adv_index = {a: i for i, a in enumerate(adv_ids)}
        self.ranges = []
        self.base = []                     # severity x exploited factor (per criticality 1)
        for a in adv_ids:
            adv = advisories[a]
            rs = []
            for r in adv["ranges"]:
                p = _parse_range(eco, r)
                if p is not None:
                    rs.append(p)
            self.ranges.append(rs)
            b = adv["severity"]
            if adv["exploited_day"] is not None and adv["exploited_day"] <= day:
                b *= 10
            self.base.append(b)
        by_key = {}
        for t in texts:
            if (eco, name, t) in yanked:
                continue
            try:
                k = _parse(eco, t)
            except ValueError:
                continue
            cur = by_key.get(k)
            if cur is None or t < cur:
                by_key[k] = t
        self.merged = {}
        self.vkeys = sorted(by_key)
        self.vtexts = [by_key[k] for k in self.vkeys]
        # classes: versions inside exactly the same advisories behave the same today (sweep over range events)
        starts, ends = [], []
        for i, rs in enumerate(self.ranges):
            for lo, hi in rs:
                starts.append((lo, i))
                if hi is not None:
                    ends.append((hi, i))
        starts.sort(key=lambda x: (x[0] is not None, x[0] if x[0] is not None else 0))
        ends.sort(key=lambda x: x[0])
        active = {}
        si = ei = 0
        sig = {}
        for pos, k in enumerate(self.vkeys):
            while si < len(starts) and (starts[si][0] is None or starts[si][0] <= k):
                i = starts[si][1]
                active[i] = active.get(i, 0) + 1
                si += 1
            while ei < len(ends) and ends[ei][0] <= k:
                i = ends[ei][1]
                active[i] -= 1
                if not active[i]:
                    del active[i]
                ei += 1
            sig.setdefault(frozenset(active), []).append(pos)
        self.classes = []
        for sg, poss in sig.items():
            self.classes.append((sg, poss, sum(self.base[i] for i in sg), [self.vkeys[q] for q in poss]))
        self.classes.sort(key=lambda c: c[1][-1], reverse=True)       # newest class first


def _parse(eco, text):
    """The ecosystem's version key; for plain, short dotted numbers ("1.0") are tolerated."""
    try:
        return versions.parse(eco, text)
    except ValueError:
        if eco == "plain":
            try:
                return tuple(int(x) for x in text.split("."))
            except ValueError:
                pass
        raise


def _parse_range(eco, r):
    lo, hi = r["introduced"], r["fixed"]
    try:
        return (None if lo is None else _parse(eco, lo), None if hi is None else _parse(eco, hi))
    except ValueError:
        return None


def _next_outside(pk, i, j):
    """Smallest position >= j (in pk.vkeys) outside every range of advisory i, or None."""
    iv = pk.merged.get(i)
    if iv is None:
        spans = []
        for lo, hi in pk.ranges[i]:
            a = 0 if lo is None else bisect_left(pk.vkeys, lo)
            b = len(pk.vkeys) if hi is None else bisect_left(pk.vkeys, hi)
            if a < b:
                spans.append((a, b))
        spans.sort()
        merged = []
        for a, b in spans:
            if merged and a <= merged[-1][1]:
                if b > merged[-1][1]:
                    merged[-1][1] = b
            else:
                merged.append([a, b])
        iv = pk.merged[i] = ([m[0] for m in merged], [m[1] for m in merged])
    starts, ends = iv
    t = bisect_right(starts, j) - 1
    if t >= 0 and j < ends[t]:
        j = ends[t]
    return j if j < len(pk.vkeys) else None


def _inside(key, r):
    lo, hi = r
    return (lo is None or key >= lo) and (hi is None or key < hi)


class _Context:
    def __init__(self, day, deployments, exposures, releases, advisories, yanked, frozen):
        self.day = day
        self.advisories = advisories
        by_pkg_adv = {}
        for aid in sorted(advisories):
            a = advisories[aid]
            by_pkg_adv.setdefault((a["ecosystem"], a["package"]), []).append(aid)
        self.pkgs = {}
        groups = {}
        for e in exposures:
            did = e["deployment_id"]
            d = deployments.get(did)
            if d is None or did in frozen or day % 7 not in d["windows"]:
                continue
            k = (e["ecosystem"], e["package"])
            if k not in d["packages"] or e["advisory_id"] not in advisories:
                continue
            groups.setdefault((did, k), []).append(e)
        # pair: (did, key, cur_key, crit, {adv_idx: horizon cost}, w_open, [(adv_idx, exposure)])
        self.pairs = []
        self.by_pkg = {}
        for (did, k), exps in sorted(groups.items()):
            pk = self.pkgs.get(k)
            if pk is None:
                pk = self.pkgs[k] = _Package(k, releases.get(k, ()), yanked, by_pkg_adv.get(k, []), advisories, day)
            try:
                cur = _parse(k[0], deployments[did]["packages"][k])
            except ValueError:
                continue
            crit = deployments[did]["criticality"]
            open_cost, listed = {}, []
            for e in exps:
                i = pk.adv_index.get(e["advisory_id"])
                if i is None:
                    continue
                over = max(0, min(HORIZON, day + HORIZON - 1 - max(e["fix_by"], day - 1)))
                open_cost[i] = crit * pk.base[i] * (HORIZON + 4 * over)
                listed.append((i, e))
            if open_cost:
                self.by_pkg.setdefault(k, []).append(len(self.pairs))
                self.pairs.append((did, k, cur, crit, open_cost, sum(open_cost.values()), listed))

    # ---- value of a pair at a version class (net gain over the horizon)
    @staticmethod
    def _val(pair, pk, sig, bsum):
        crit, open_cost, w_open = pair[3], pair[4], pair[5]
        cost = crit * HORIZON * bsum
        for i in sig.intersection(open_cost):
            cost += open_cost[i] - crit * HORIZON * pk.base[i]
        return w_open - cost

    @staticmethod
    def _closes(pair, sig):
        return not pair[4].keys() <= sig

    def plan_value(self, assign):
        idx = {(p[0], p[1]): n for n, p in enumerate(self.pairs)}
        total = 0
        for did, k, text in assign:
            pair = self.pairs[idx[(did, k)]]
            pk = self.pkgs[k]
            key = _parse(k[0], text)
            sig = frozenset(i for i, rs in enumerate(pk.ranges) if any(_inside(key, r) for r in rs))
            total += self._val(pair, pk, sig, sum(pk.base[i] for i in sig))
        return total

    # ---- the starting policy
    def baseline(self, slots):
        day = self.day
        cands = []
        for n, pair in enumerate(self.pairs):
            did, k, cur, crit, _, _, listed = pair
            pk = self.pkgs[k]
            for i, e in listed:
                a = self.advisories[pk.adv_ids[i]]
                w = crit * a["severity"]
                if a["exploited_day"] is not None and a["exploited_day"] <= day:
                    w *= 10
                if day > e["fix_by"]:
                    w *= 5
                cands.append((-w, did, pk.adv_ids[i], n, i))
        cands.sort()
        out, used_pairs, used_slots = [], set(), set()
        for _, did, aid, n, i in cands:
            if n in used_pairs:
                continue
            pair = self.pairs[n]
            k, cur = pair[1], pair[2]
            pk = self.pkgs[k]
            rs = pk.ranges[i]
            pos = bisect_right(pk.vkeys, cur)
            while True:
                pos = _next_outside(pk, i, pos)
                if pos is None:
                    break
                slot = ("plain", n) if k[0] == "plain" else (k, pk.vkeys[pos])
                if slot in used_slots or len(used_slots) < slots:
                    used_slots.add(slot)
                    used_pairs.add(n)
                    out.append((did, k, pk.vtexts[pos]))
                    break
                pos += 1
        return out

    # ---- the better strategy
    def _prune(self):
        """Under heavy load keep only the classes no newer class dominates: a newer class whose advisories are
        a subset closes at least as much and opens no more, for every pair that can reach the older one."""
        evals = sum(len(self.pkgs[k].classes) * len(ns) for k, ns in self.by_pkg.items())
        if evals <= PRUNE_ABOVE:
            return
        for k in self.by_pkg:
            pk = self.pkgs[k]
            kept = []
            for cls in pk.classes:                       # newest class first
                if not any(c[0] <= cls[0] for c in kept):
                    kept.append(cls)
            pk.classes = kept

    def _items(self):
        """items: [{"k", "text", "vals": {pair: value}}]; pair_items: pair -> [(value, item)]"""
        items = []
        pair_items = {}

        def add(k, text, vals):
            it = len(items)
            items.append({"k": k, "text": text, "vals": vals})
            for n, v in vals.items():
                pair_items.setdefault(n, []).append((v, it))

        for k, ns in self.by_pkg.items():
            pk = self.pkgs[k]
            if not pk.vkeys:
                continue
            if k[0] == "plain":
                for n in ns:
                    pair = self.pairs[n]
                    best = None
                    for sig, poss, bsum, ckeys in pk.classes:
                        j = bisect_right(ckeys, pair[2])
                        if j >= len(poss) or not self._closes(pair, sig):
                            continue
                        v = self._val(pair, pk, sig, bsum)
                        if best is None or v > best[0]:
                            best = (v, pk.vtexts[poss[j]])
                    if best is not None:
                        add(k, best[1], {n: best[0]})
            else:
                maxcur = max(self.pairs[n][2] for n in ns)
                for sig, poss, bsum, ckeys in pk.classes:
                    j = bisect_right(ckeys, maxcur)
                    rep = poss[j] if j < len(poss) else poss[-1]
                    rk = pk.vkeys[rep]
                    vals = {}
                    for n in ns:
                        pair = self.pairs[n]
                        if rk > pair[2] and self._closes(pair, sig):
                            vals[n] = self._val(pair, pk, sig, bsum)
                    if vals:
                        add(k, pk.vtexts[rep], vals)
        return items, pair_items

    def better(self, slots):
        self._prune()
        items, pair_items = self._items()
        assigned = {}                      # pair -> (value, item)
        count = {}                         # item -> assigned pairs
        state = {"used": 0}

        def gain(it):
            g = 0
            for n, v in items[it]["vals"].items():
                a = assigned.get(n)
                base = a[0] if a else 0
                if v > base:
                    g += v - base
            return g

        def take(it, force_pair=None):
            """Open item `it`: every pair it improves moves to it (and force_pair joins regardless)."""
            if count.get(it, 0) == 0:
                state["used"] += 1
            for n, v in items[it]["vals"].items():
                a = assigned.get(n)
                if n == force_pair or v > (a[0] if a else 0):
                    if a and a[1] != it:
                        count[a[1]] -= 1
                        if count[a[1]] == 0:
                            state["used"] -= 1
                    if not a or a[1] != it:
                        count[it] = count.get(it, 0) + 1
                    assigned[n] = (v, it)

        heap = [(-g, it) for it in range(len(items)) for g in (gain(it),) if g > 0]
        heapq.heapify(heap)
        while heap and state["used"] < slots:
            neg, it = heapq.heappop(heap)
            if count.get(it, 0) > 0:
                continue
            g = gain(it)
            if g <= 0:
                continue
            if g < -neg:
                heapq.heappush(heap, (-g, it))
                continue
            take(it)

        if state["used"] < slots:
            order = sorted((n for n in pair_items if n not in assigned),
                           key=lambda n: (-max(v for v, _ in pair_items[n]), n))
            for n in order:
                if n in assigned:
                    continue
                if state["used"] >= slots and not any(count.get(it, 0) > 0 for _, it in pair_items[n]):
                    break
                v, it = max(pair_items[n], key=lambda x: (x[0], -x[1]))
                if count.get(it, 0) == 0 and state["used"] >= slots:
                    # every slot taken: only free joins remain possible
                    opts = [(v2, it2) for v2, it2 in pair_items[n] if count.get(it2, 0) > 0]
                    if not opts:
                        break
                    v, it = max(opts, key=lambda x: (x[0], -x[1]))
                take(it, force_pair=n)
        return [(self.pairs[n][0], self.pairs[n][1], items[it]["text"]) for n, (v, it) in assigned.items()]
