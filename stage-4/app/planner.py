"""Item H4: the patch planner for stage 3 (stage-3 "Requirements", "Plans", "A starting policy"; stage-2 slots, yanks, freezes).

plan(day, slots, deployments, exposures, releases, advisories, yanked=frozenset(), frozen=frozenset(),
     accepted=frozenset(), strategy=None) -> [{"deployment_id", "ecosystem", "package", "version"}]

Pure.  A package is KEY = (ecosystem, name).  deployments {id: {criticality, windows, packages: {KEY: text}}};
exposures = the open section-9 dicts (with ecosystem and package; "via" is ignored);
releases {KEY: [{"version": text, "requires": [{"package", "range": {"introduced", "fixed"}}]}]} (bare texts tolerated);
advisories {id: {ecosystem, package, ranges, severity, exploited_day}}; yanked = {(ecosystem, package, text)};
frozen = {deployment id} frozen on `day`; accepted = {(deployment id, advisory id)} accepted on `day` (left off, as in stage-4 "Accepted risk").  Versions compare in the ecosystem's order (app.versions);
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
import gc
import heapq
import os
import time
from bisect import bisect_left, bisect_right

from . import versions

DEFAULT_STRATEGY = "better"
HORIZON = 7
GUARD_MAX_EXPOSURES = 600     # compare with the starting policy's plan only in worlds this small
ITEMS_PER_PAIR = 4           # candidate version classes (bundles) kept per exposed package of a deployment
BIG_WORLD_PAIRS = 3000       # above this many exposed pairs, keep fewer candidate bundles per pair
MAX_OPTIONS = 8              # companion versions tried per requirement
MAX_EXTRA = 5                # most companions added to one forced upgrade
NODE_CAP = 500               # search nodes per completion
TIME_BUDGET = 0.25           # seconds after which the rule-4 fill stops looking
PRUNE_ABOVE = 60000          # class x pair evaluations above which dominated classes are dropped


def plan(day, slots, deployments, exposures, releases, advisories, yanked=frozenset(), frozen=frozenset(),
         accepted=frozenset(), strategy=None):
    strategy = strategy or os.environ.get("PLANNER_STRATEGY") or DEFAULT_STRATEGY
    if slots <= 0:
        return []
    if accepted:
        # stage 4: an exposure accepted on the plan's day is off the starting list, does not count for rule 4
        # and has no value; the deployment's other exposures and rule 3 still see its package as it is
        exposures = [e for e in exposures if (e["deployment_id"], e["advisory_id"]) not in accepted]
    # the planner allocates many small objects; with a big service heap the cyclic collector would rescan
    # everything several times during one plan, so it is paused for the call
    was_enabled = gc.isenabled()
    gc.disable()
    try:
        ctx = _Context(day, deployments, exposures, releases, advisories, yanked, frozen)
        if not ctx.pairs:
            return []
        if strategy == "baseline":
            return ctx.out(ctx.baseline(slots))
        mine = ctx.better(slots)
        if len(ctx.entries) <= GUARD_MAX_EXPOSURES:
            base = ctx.baseline(slots)
            if ctx.plan_value(base) > ctx.plan_value(mine):
                return ctx.out(base)
        return ctx.out(mine)
    finally:
        if was_enabled:
            gc.enable()


class _Package:
    """Usable (released, not yanked) distinct versions of one package and the advisories on it."""

    def __init__(self, key, records, yanked, adv_ids, advisories, day):
        eco, name = key
        records = [r if isinstance(r, dict) else {"version": r, "requires": []} for r in records]
        texts = [r["version"] for r in records]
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
        self.reqs = {}                     # version key -> [(name, lo, hi)] of that release (lo False: unparsable)
        for r in sorted(records, key=lambda r: r["version"]):
            try:
                rk = _parse(eco, r["version"])
            except ValueError:
                continue
            if rk in self.reqs:
                continue
            lst = []
            for q in r.get("requires") or ():
                rg = _parse_range(eco, q["range"])
                lst.append((q["package"],) + (rg if rg is not None else (False, False)))
            self.reqs[rk] = lst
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
        self.pos_sig = [None] * len(self.vkeys)
        for sg, poss in sig.items():
            bs = sum(self.base[i] for i in sg)
            self.classes.append((sg, poss, bs, [self.vkeys[q] for q in poss]))
            for q in poss:
                self.pos_sig[q] = (sg, bs)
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


class _DState:
    """One deployment: what it runs (parsed) and, lazily, who requires what of it."""

    def __init__(self, did, dep):
        self.did = did
        self.crit = dep["criticality"]
        self.cur = {}                      # KEY -> version key
        self.text = {}
        for k, t in dep["packages"].items():
            try:
                self.cur[k] = _parse(k[0], t)
                self.text[k] = t
            except ValueError:
                pass
        self.rev = None                    # KEY -> [(runner KEY, lo, hi)] requirements on KEY by what runs now


class _Context:
    def __init__(self, day, deployments, exposures, releases, advisories, yanked, frozen):
        self.day = day
        self.deployments = deployments
        self.releases = releases
        self.yanked = yanked
        self.advisories = advisories
        self.by_pkg_adv = {}
        for aid in sorted(advisories):
            a = advisories[aid]
            self.by_pkg_adv.setdefault((a["ecosystem"], a["package"]), []).append(aid)
        self.pkgs = {}
        self.dstates = {}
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
        self.pairs = []
        self.popen = {}                    # (did, key) -> (open_cost, w_open)
        self.entries = []                  # (-weight, did, advisory_id, key, adv_idx)
        for (did, k), exps in sorted(groups.items()):
            pk = self.pk(k)
            ds = self.ds(did)
            if k not in ds.cur:
                continue
            crit = ds.crit
            open_cost = {}
            for e in exps:
                i = pk.adv_index.get(e["advisory_id"])
                if i is None:
                    continue
                over = max(0, min(HORIZON, day + HORIZON - 1 - max(e["fix_by"], day - 1)))
                open_cost[i] = crit * pk.base[i] * (HORIZON + 4 * over)
                a = advisories[e["advisory_id"]]
                w = crit * a["severity"]
                if a["exploited_day"] is not None and a["exploited_day"] <= day:
                    w *= 10
                if day > e["fix_by"]:
                    w *= 5
                self.entries.append((-w, did, e["advisory_id"], k, i))
            if open_cost:
                self.popen[(did, k)] = (open_cost, sum(open_cost.values()))
                self.pairs.append((did, k))
        self.entries.sort()

    def pk(self, k):
        p = self.pkgs.get(k)
        if p is None:
            p = self.pkgs[k] = _Package(k, self.releases.get(k, ()), self.yanked, self.by_pkg_adv.get(k, []),
                                        self.advisories, self.day)
        return p

    def ds(self, did):
        d = self.dstates.get(did)
        if d is None:
            d = self.dstates[did] = _DState(did, self.deployments[did])
        return d

    def out(self, assign):
        """assign: {did: {KEY: pos}} -> plan dicts in a deterministic order."""
        res = []
        for did in sorted(assign):
            for k in sorted(assign[did]):
                res.append({"deployment_id": did, "ecosystem": k[0], "package": k[1],
                            "version": self.pk(k).vtexts[assign[did][k]]})
        return res

    # ---- value of one pair at one version position (net gain over the horizon)
    def pair_val(self, did, k, pos):
        pk = self.pk(k)
        sig, bsum = pk.pos_sig[pos]
        crit = self.ds(did).crit
        open_cost, w_open = self.popen.get((did, k), ({}, 0))
        cost = crit * HORIZON * bsum
        for i in sig.intersection(open_cost):
            cost += open_cost[i] - crit * HORIZON * pk.base[i]
        return w_open - cost

    def plan_value(self, assign):
        return sum(self.pair_val(did, k, pos) for did, ups in assign.items() for k, pos in ups.items())

    # ---- requirements (stage-3 rule 3, third sentence)
    def _final(self, ds, assign, k):
        pos = assign.get(k)
        if pos is not None:
            return self.pk(k).vkeys[pos]
        return ds.cur.get(k)

    def _holds(self, ds, assign, eco, name, lo, hi):
        if lo is False:
            return False
        v = self._final(ds, assign, (eco, name))
        return v is not None and (lo is None or v >= lo) and (hi is None or v < hi)

    def _reverse(self, ds):
        if ds.rev is None:
            rev = {}
            for q, vk in ds.cur.items():
                for name, lo, hi in self.pk(q).reqs.get(vk, ()):
                    rev.setdefault((q[0], name), []).append((q, lo, hi))
            ds.rev = rev
        return ds.rev

    def first_violation(self, ds, assign):
        pkgs = self.pkgs
        keys = sorted(assign) if len(assign) > 1 else list(assign)
        for k in keys:
            pk = pkgs.get(k) or self.pk(k)
            reqs = pk.reqs.get(pk.vkeys[assign[k]])
            if reqs:
                for name, lo, hi in reqs:
                    if not self._holds(ds, assign, k[0], name, lo, hi):
                        return ("a", k, name, lo, hi)
        rev = ds.rev if ds.rev is not None else self._reverse(ds)
        if rev:
            for p in keys:
                lst = rev.get(p)
                if not lst:
                    continue
                for q, lo, hi in lst:
                    if q in assign:
                        continue
                    if not self._holds(ds, assign, p[0], p[1], lo, hi):
                        return ("b", q)
        return None

    def consistent(self, ds, assign):
        return self.first_violation(ds, assign) is None

    def _newer_positions(self, ds, k):
        pk = self.pk(k)
        cur = ds.cur.get(k)
        if cur is None:
            return range(0)
        return range(bisect_right(pk.vkeys, cur), len(pk.vkeys))

    def complete(self, ds, base, forced):
        """Smallest consistent sets (dicts KEY -> pos) containing `base` and `forced`, adding only packages the
        deployment runs; all those of the smallest size found (bounded search)."""
        start = dict(base)
        for k, pos in forced.items():
            if k in start and start[k] != pos:
                return []
            start[k] = pos
        found = []
        nodes = [0]

        def dfs(assign, limit):
            nodes[0] += 1
            if nodes[0] > NODE_CAP:
                return
            v = self.first_violation(ds, assign)
            if v is None:
                found.append(dict(assign))
                return
            if len(assign) >= limit:
                return
            if v[0] == "a":
                _, k, name, lo, hi = v
                r = (k[0], name)
                if lo is False or r not in ds.cur or r in assign:
                    return
                pk = self.pk(r)
                opts = [p for p in self._newer_positions(ds, r)
                        if (lo is None or pk.vkeys[p] >= lo) and (hi is None or pk.vkeys[p] < hi)][:MAX_OPTIONS]
            else:
                r = v[1]
                opts = list(self._newer_positions(ds, r))[:MAX_OPTIONS]
            for p in opts:
                assign[r] = p
                dfs(assign, limit)
                del assign[r]

        for extra in range(MAX_EXTRA + 1):
            dfs(start, len(start) + extra)
            if found or nodes[0] > NODE_CAP:
                break
        return found

    # ---- slots
    def slot_keys(self, did, assign):
        keys = set()
        for k, pos in assign.items():
            if k[0] == "plain":
                keys.add(("plain", did, k))
            else:
                keys.add((k, self.pk(k).vkeys[pos]))
        return keys

    def _outside(self, k, i, pos):
        return _next_outside(self.pk(k), i, pos) == pos

    # ---- the starting policy (stage-3 section 14)
    def baseline(self, slots):
        assign = {}                        # did -> {KEY: pos}
        used = set()
        while True:
            added = False
            for _, did, aid, k, i in self.entries:
                a = assign.setdefault(did, {})
                if k in a:
                    continue
                ds, pk = self.ds(did), self.pk(k)
                pos = bisect_right(pk.vkeys, ds.cur[k])
                while True:
                    pos = _next_outside(pk, i, pos)
                    if pos is None:
                        break
                    trial = dict(a)
                    trial[k] = pos
                    if self.consistent(ds, trial):
                        keys = used | self.slot_keys(did, {k: pos})
                        if len(keys) <= slots:
                            a[k] = pos
                            used = keys
                            added = True
                            break
                    pos += 1
            if added:
                continue
            for _, did, aid, k, i in self.entries:
                a = assign.setdefault(did, {})
                if k in a:
                    continue
                ds, pk = self.ds(did), self.pk(k)
                best = None
                pos = bisect_right(pk.vkeys, ds.cur[k])
                tries = 0
                while tries < 30:
                    pos = _next_outside(pk, i, pos)
                    if pos is None:
                        break
                    tries += 1
                    for s in self.complete(ds, a, {k: pos}):
                        new = {kk: pp for kk, pp in s.items() if kk not in a}
                        keys = used | self.slot_keys(did, new)
                        if len(keys) <= slots:
                            if best is None or (len(new), pos) < best[0]:
                                best = ((len(new), pos), new, keys)
                    pos += 1
                if best is not None:
                    a.update(best[1])
                    used = best[2]
                    added = True
                    break
            if not added:
                break
        return {d: a for d, a in assign.items() if a}

    # ---- the better strategy
    def _prune(self):
        evals = sum(len(self.pk(k).classes) for _, k in self.pairs)
        if evals <= PRUNE_ABOVE:
            return
        for k in {k for _, k in self.pairs}:
            pk = self.pk(k)
            kept = []
            for cls in pk.classes:                       # newest class first
                if not any(c[0] <= cls[0] for c in kept):
                    kept.append(cls)
            pk.classes = kept

    def _items(self):
        """Candidate bundles: one forced upgrade of an exposed package plus the smallest consistent companions."""
        self._prune()
        maxcur = {}
        for did, k in self.pairs:
            c = self.ds(did).cur[k]
            if k not in maxcur or c > maxcur[k]:
                maxcur[k] = c
        items, seen = [], set()
        for did, k in self.pairs:
            ds, pk = self.ds(did), self.pk(k)
            if not pk.vkeys:
                continue
            cur = ds.cur[k]
            open_cost = self.popen[(did, k)][0]
            cands = []
            for sig, poss, bsum, ckeys in pk.classes:
                if open_cost.keys() <= sig:
                    continue
                j = bisect_right(ckeys, cur)
                if j >= len(ckeys):
                    continue
                cands.append((-self.pair_val(did, k, poss[j]), len(cands), sig, poss, ckeys, j))
            cands.sort(key=lambda c: c[:2])                # best single-upgrade value first
            made = 0
            per_pair = ITEMS_PER_PAIR if len(self.pairs) <= BIG_WORLD_PAIRS else 2
            for _, _, sig, poss, ckeys, j in cands:
                if made >= per_pair:
                    break
                order = list(range(j, len(ckeys)))
                if k[0] != "plain":
                    r = bisect_right(ckeys, maxcur[k])
                    if r < len(ckeys) and r in order:
                        order.remove(r)
                        order.insert(0, r)
                got = None
                for idx in order[:3]:
                    res = self.complete(ds, {}, {k: poss[idx]})
                    if res:
                        got = min(res, key=lambda s: (len(s), sorted(s.items())))
                        break
                if got is None:
                    continue
                made += 1
                sig_key = (did, tuple(sorted(got.items())))
                if sig_key in seen:
                    continue
                seen.add(sig_key)
                items.append((did, got))
        return items

    def better(self, slots):
        deadline = time.monotonic() + TIME_BUDGET
        items = self._items()
        assign = {}                        # did -> {KEY: pos}
        used = set()
        by_slot = {}
        for n, (did, bundle) in enumerate(items):
            for key in self.slot_keys(did, bundle):
                if key[0] != "plain":
                    by_slot.setdefault(key, []).append(n)

        lastgain = {}

        def evaluate(n):
            did, bundle = items[n]
            base = assign.get(did, {})
            new = {}
            for k, pos in bundle.items():
                if k in base:
                    if base[k] != pos:
                        return None
                else:
                    new[k] = pos
            if not new:
                return None
            merged = dict(base)
            merged.update(new)
            if not self.consistent(self.ds(did), merged):
                return None
            gain = sum(self.pair_val(did, k, pos) for k, pos in new.items())
            if gain <= 0:
                return None
            cost = len(self.slot_keys(did, new) - used)
            if len(used) + cost > slots:
                return None
            lastgain[n] = gain
            return (gain * 1e9 if cost == 0 else gain / cost), new, cost

        heap = []
        for n, (did, bundle) in enumerate(items):          # cheap first estimate; the real check happens on pop
            gain = 0
            for k, pos in bundle.items():
                gain += self.pair_val(did, k, pos)
            if gain > 0:
                lastgain[n] = gain
                cost = len(self.slot_keys(did, bundle))
                heap.append((-(gain / cost), n))
        heapq.heapify(heap)
        while heap and len(used) < slots:
            neg, n = heapq.heappop(heap)
            ev = evaluate(n)
            if ev is None:
                continue
            if ev[0] < -neg * (1 - 1e-9) and heap and ev[0] < -heap[0][0]:
                heapq.heappush(heap, (-ev[0], n))
                continue
            did = items[n][0]
            opened = self.slot_keys(did, ev[1]) - used
            assign.setdefault(did, {}).update(ev[1])
            used |= opened
            for key in opened:
                for m in by_slot.get(key, ()):
                    g = lastgain.get(m)
                    if g:                                  # its slot is paid for now: bump it, it is re-checked on pop
                        heapq.heappush(heap, (-g * 1e9, m))

        # rule 4: spare slots go to any set that closes an open exposure
        dead = set()
        while len(used) < slots and time.monotonic() < deadline:
            chosen = None
            for _, did, aid, k, i in self.entries:
                a = assign.setdefault(did, {})
                if k in a or (did, k, i) in dead:
                    continue
                ds, pk = self.ds(did), self.pk(k)
                best = None
                pos = bisect_right(pk.vkeys, ds.cur[k])
                tries = 0
                while tries < 12:
                    pos = _next_outside(pk, i, pos)
                    if pos is None:
                        break
                    tries += 1
                    for s in self.complete(ds, a, {k: pos}):
                        new = {kk: pp for kk, pp in s.items() if kk not in a}
                        cost = len(self.slot_keys(did, new) - used)
                        if len(used) + cost <= slots:
                            cand = (cost, len(new), pos)
                            if best is None or cand < best[0]:
                                best = (cand, new)
                    pos += 1
                if best is None:
                    dead.add((did, k, i))
                    continue
                chosen = (did, best[1])
                break
            if chosen is None:
                break
            did, new = chosen
            assign[did].update(new)
            used |= self.slot_keys(did, new)
            dead = {x for x in dead if x[0] != did}
        return {d: a for d, a in assign.items() if a}
