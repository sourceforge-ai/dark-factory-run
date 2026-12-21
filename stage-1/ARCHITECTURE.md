# Architecture (stage 1) - test-facing interfaces

## Planner (W4)
`app/planner.py`: `plan(day, slots, deployments, exposures, releases, advisories) -> [{"deployment_id","package","version"}]`, pure.
deployments {id:{criticality,windows,packages:{pkg:ver}}}; exposures = open section-9 dicts; releases {pkg:[versions]}; advisories {id:{package,ranges,severity,exploited_day}}.
tests/test_planner.py asserts strictly rules 3 and 4 (every upgrade closes at least one open exposure; count == min(slots, closable (deployment,package) pairs); inputs not mutated; large world < 1s) and quality (>= the section-14 policy on one-day worlds with shared windows and fix_by past or >= 60 days away; strictly better on two constructed worlds). tests/test_http_plans.py checks the same rules over HTTP.

### Planner method (W4, measured results in notes/stage-1/W4.md)
`PLANNER_STRATEGY=baseline|better` (default better). baseline = section 14. better = per (deployment, package) pair, choose the released newer version with the best net gain (weight closed minus weight newly opened by landing in another advisory, valued over 7 days incl. x10 exploited and the x5 overdue step), oldest among equal-effect versions; fill slots with the highest-net pairs. Quarter simulation: lower loss than baseline on average at every slot level (-0.2% .. -7.5%), worse on 4 of 120 runs by at most 0.75%. Largest world plans in <= 0.3 s.
