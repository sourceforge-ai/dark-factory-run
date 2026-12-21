"""Stage-3 quarter simulation: baseline vs better planner with requirements, ecosystems, shared slots, yanks, freezes.
Usage: python measure_h4.py [seeds...]   (run from anywhere)"""
import os, random, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "stage-3"))
from app import planner, versions

ECOS = ("plain", "wren", "heron", "crane")
def fb(o, s): return o + (7 if s >= 90 else 30 if s >= 70 else 90 if s >= 40 else 180)

def world(seed, ndep=40, npkg=10, days=90):
    r = random.Random(seed)
    pkgs = [(r.choice(ECOS), "p%02d" % i) for i in range(npkg)]
    def mkreq(p):
        same = [q for q in pkgs if q[0] == p[0] and q != p]
        if same and r.random() < 0.3:
            q = r.choice(same); a = r.randint(0, 3)
            return [{"package": q[1], "range": {"introduced": ("1.%d.0" % a) if r.random() < .5 else None,
                                                "fixed": None if r.random() < .5 else "1.%d.0" % (a + 3)}}]
        return []
    rel = {p: [{"version": "1.%d.0" % i, "requires": mkreq(p)} for i in range(r.randint(3, 6))] for p in pkgs}
    # deployments start on versions whose requirements hold as far as possible (they may not all)
    dep = {"d%03d" % i: {"criticality": r.randint(1, 5), "windows": r.sample(range(7), r.randint(1, 4)),
           "packages": {p: r.choice(rel[p][:3])["version"] for p in r.sample(pkgs, r.randint(3, 7))}} for i in range(ndep)}
    events, n = {}, 0
    for d in range(days):
        for p in pkgs:
            if r.random() < 0.05:
                events.setdefault(d, []).append(("rel", p, mkreq(p)))
            if r.random() < 0.01:
                events.setdefault(d, []).append(("yank", p))
        for _ in range(r.choice([0, 0, 1, 2, 3])):
            p = r.choice(pkgs); k = r.randint(3, 6)
            a, b = sorted(r.sample(range(k + 1), 2))
            ranges = [{"introduced": "1.%d.0" % a if r.random() < .6 else None, "fixed": "1.%d.0" % b if b < k else None}]
            events.setdefault(d, []).append(("adv", "A%04d" % n, {"ecosystem": p[0], "package": p[1], "ranges": ranges,
                                                                  "severity": r.randint(10, 100), "exploited_day": None}))
            if r.random() < .25: events[d].append(("exp", "A%04d" % n))
            n += 1
        if r.random() < .3:
            events.setdefault(d, []).append(("freeze", "d%03d" % r.randrange(ndep), d + r.randint(0, 5)))
    return dep, rel, events, days

def inside(k, v, ranges):
    key = versions.parse(k[0], v)
    for g in ranges:
        lo = None if g["introduced"] is None else versions.parse(k[0], g["introduced"])
        hi = None if g["fixed"] is None else versions.parse(k[0], g["fixed"])
        if (lo is None or key >= lo) and (hi is None or key < hi): return True
    return False

def run(seed, strategy, slots):
    dep, rel, events, days = world(seed)
    rel = {p: [dict(x) for x in v] for p, v in rel.items()}; adv = {}; opened = {}; loss = 0; t_max = 0
    yanked = set(); freezes = {}
    for d in range(days):
        for ev in events.get(d, []):
            if ev[0] == "rel":
                m = max(int(x["version"].split(".")[1]) for x in rel[ev[1]]); rel[ev[1]].append({"version": "1.%d.0" % (m + 1), "requires": ev[2]})
            elif ev[0] == "yank":
                cand = [x["version"] for x in rel[ev[1]] if (ev[1][0], ev[1][1], x["version"]) not in yanked]
                if len(cand) > 1: yanked.add((ev[1][0], ev[1][1], cand[-1]))
            elif ev[0] == "adv": adv[ev[1]] = dict(ev[2])
            elif ev[0] == "exp": adv[ev[1]]["exploited_day"] = d
            else: freezes.setdefault(ev[1], []).append((d, ev[2]))
        def refresh():
            cur = {}
            for did, x in dep.items():
                for aid, a in adv.items():
                    k = (a["ecosystem"], a["package"]); v = x["packages"].get(k)
                    if v is not None and inside(k, v, a["ranges"]):
                        cur[(did, aid)] = opened.get((did, aid), d)
            opened.clear(); opened.update(cur)
        refresh()
        ex = [{"deployment_id": did, "advisory_id": aid, "ecosystem": adv[aid]["ecosystem"], "package": adv[aid]["package"],
               "version": dep[did]["packages"][(adv[aid]["ecosystem"], adv[aid]["package"])], "opened_day": o,
               "fix_by": fb(o, adv[aid]["severity"]), "exploited": adv[aid]["exploited_day"] is not None, "overdue": False, "via": []}
              for (did, aid), o in sorted(opened.items())]
        frozen = frozenset(x for x, fs in freezes.items() if any(a <= d <= b for a, b in fs))
        t0 = time.time(); plan = planner.plan(d, slots, dep, ex, rel, adv, yanked=frozenset(yanked), frozen=frozen, strategy=strategy)
        t_max = max(t_max, time.time() - t0)
        for u in plan: dep[u["deployment_id"]]["packages"][(u["ecosystem"], u["package"])] = u["version"]
        refresh()
        for (did, aid), o in opened.items():
            a = adv[aid]; w = dep[did]["criticality"] * a["severity"]
            if a["exploited_day"] is not None and a["exploited_day"] <= d: w *= 10
            if d > fb(o, a["severity"]): w *= 5
            loss += w
    return loss, t_max

if __name__ == "__main__":
    seeds = [int(x) for x in sys.argv[1:]] or [101, 202, 303, 404, 505, 606, 707]
    for slots in (2, 5, 15):
        d = []
        for s in seeds:
            b, tb = run(s, "baseline", slots); m, tm = run(s, "better", slots)
            d.append(100.0 * (m - b) / max(b, 1))
            print("slots=%d seed=%d baseline=%d better=%d (%+.1f%%) max_plan_ms better=%.1f baseline=%.1f" % (slots, s, b, m, d[-1], tm * 1e3, tb * 1e3), flush=True)
        print("slots=%d: worse on %d/%d, mean %+.2f%%, worst %+.2f%%" % (slots, sum(v > 0 for v in d), len(d), sum(d) / len(d), max(d)), flush=True)
