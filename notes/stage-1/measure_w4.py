"""Quarter simulation: baseline vs better planner (spec section 11 loss). Usage: python measure_w4.py [seeds]"""
import os, random, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "stage-1"))
from app import planner

def ver(v): return tuple(int(x) for x in v.split("."))
def inside(v, ranges):
    return any((r["introduced"] is None or ver(v) >= ver(r["introduced"])) and (r["fixed"] is None or ver(v) < ver(r["fixed"])) for r in ranges)
def fb(o, s): return o + (7 if s >= 90 else 30 if s >= 70 else 90 if s >= 40 else 180)

OPEN_ENDED = True   # also publish advisories with an open-ended 'introduced' range (hits newest releases)

def world(seed, ndep=60, npkg=12, days=90):
    r = random.Random(seed)
    pkgs = ["p%02d" % i for i in range(npkg)]
    rel = {p: ["1.%d.0" % i for i in range(r.randint(3, 6))] for p in pkgs}
    dep = {"d%03d" % i: {"criticality": r.randint(1, 5), "windows": r.sample(range(7), r.randint(1, 4)),
           "packages": {p: r.choice(rel[p][:3]) for p in r.sample(pkgs, r.randint(3, 8))}} for i in range(ndep)}
    events = {}   # day -> [("rel",pkg,ver)|("adv",id,adv)|("exp",id)]
    n = 0
    for d in range(days):
        for p in pkgs:
            if r.random() < 0.05:
                last = max(rel[p], key=ver); m = ver(last)
                events.setdefault(d, []).append(("rel", p, "1.%d.0" % (m[1] + 1)))
        for _ in range(r.choice([0, 0, 1, 2, 3])):
            p = r.choice(pkgs); vs = sorted(rel[p], key=ver)
            a, b = sorted(r.sample(range(len(vs) + 1), 2))
            ranges = [{"introduced": vs[a] if a < len(vs) and r.random() < .6 else None, "fixed": vs[b] if b < len(vs) else None}]
            if OPEN_ENDED and r.random() < .3 and len(vs) > 4:
                ranges.append({"introduced": vs[-2], "fixed": None})
            events.setdefault(d, []).append(("adv", "A%04d" % n, {"package": p, "ranges": ranges, "severity": r.randint(10, 100), "exploited_day": None}))
            if r.random() < .25: events[d].append(("exp", "A%04d" % n))
            n += 1
    return dep, rel, events, days

def run(seed, strategy, slots):
    dep, rel, events, days = world(seed)
    rel = {p: list(v) for p, v in rel.items()}; adv = {}; opened = {}; loss = 0; t_max = 0
    for d in range(days):
        for ev in events.get(d, []):
            if ev[0] == "rel": rel[ev[1]].append(ev[2])
            elif ev[0] == "adv": adv[ev[1]] = dict(ev[2])
            else: adv[ev[1]]["exploited_day"] = d
        def refresh():
            cur = {}
            for did, x in dep.items():
                for aid, a in adv.items():
                    v = x["packages"].get(a["package"])
                    if v is not None and inside(v, a["ranges"]):
                        k = (did, aid); cur[k] = opened.get(k, d)
            opened.clear(); opened.update(cur)
        refresh()
        ex = [{"deployment_id": did, "advisory_id": aid, "package": adv[aid]["package"], "version": dep[did]["packages"][adv[aid]["package"]],
               "opened_day": o, "fix_by": fb(o, adv[aid]["severity"]), "exploited": adv[aid]["exploited_day"] is not None, "overdue": False}
              for (did, aid), o in sorted(opened.items())]
        t0 = time.time(); plan = planner.plan(d, slots, dep, ex, rel, adv, strategy=strategy); t_max = max(t_max, time.time() - t0)
        for u in plan: dep[u["deployment_id"]]["packages"][u["package"]] = u["version"]
        refresh()
        for (did, aid), o in opened.items():
            a = adv[aid]; w = dep[did]["criticality"] * a["severity"]
            if a["exploited_day"] is not None and a["exploited_day"] <= d: w *= 10
            if d > fb(o, a["severity"]): w *= 5
            loss += w
    return loss, t_max

if __name__ == "__main__":
    seeds = [int(x) for x in sys.argv[1:]] or [101, 202, 303, 404, 505, 606, 707]
    for slots in (3, 8):
        for s in seeds:
            b, tb = run(s, "baseline", slots); m, tm = run(s, "better", slots)
            print("slots=%d seed=%d baseline=%d better=%d (%+.1f%%) max_plan_ms base=%.1f better=%.1f %s" % (slots, s, b, m, 100.0 * (m - b) / max(b, 1), tb * 1e3, tm * 1e3, "WIN" if m < b else "NOT-BETTER"))
