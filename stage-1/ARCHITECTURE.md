# Architecture (stage 1) - test-facing interfaces

## Planner (W4)
`app/planner.py`: `plan(day, slots, deployments, exposures, releases, advisories) -> [{"deployment_id","package","version"}]`, pure.
deployments {id:{criticality,windows,packages:{pkg:ver}}}; exposures = open section-9 dicts; releases {pkg:[versions]}; advisories {id:{package,ranges,severity,exploited_day}}.
tests/test_planner.py asserts strictly rules 3 and 4 (every upgrade closes at least one open exposure; count == min(slots, closable (deployment,package) pairs); inputs not mutated; large world < 1s) and quality (>= the section-14 policy on one-day worlds with shared windows and fix_by past or >= 60 days away; strictly better on two constructed worlds). tests/test_http_plans.py checks the same rules over HTTP.
