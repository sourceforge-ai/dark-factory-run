# Architecture (stage 1)

## W2 domain modules (pure, no I/O)
`app/versions.py`: `parse_version(s)->(int,int,int)` (ValueError otherwise), `in_range(v, range)`, `valid_range(r)`, `valid_package_name(s)`, `valid_id(s)` (bool; non-str False).
`app/exposure.py`: `fix_by(opened_day, severity)`, `weight(criticality, severity, exploited_day|None, fix_by, d)`, and `Engine`.

### Engine API (state = `engine.state`, a plain JSON-serialisable dict; `Engine(state)` restores)
- `add_deployment(dep_id, team_id, criticality, windows)`; `record_release(package, version, day)`
- `apply_scan(dep_id, day, packages: {pkg: ver})` replaces what runs; opens/closes exposures; version change still in range keeps the exposure (D3); reopen = new opened_day/fix_by.
- `publish_advisory(adv: {advisory_id, package, ranges, severity, likelihood}, day)` opens exposures for deployments already running a version in range at opened_day=day.
- `flag_exploited(adv_id, day)`; `change(dep_id, day, criticality=None, windows=None)` (never moves fix_by; weights use criticality in effect on day d).
- `open_exposures(day)` -> section-9 dicts sorted by (deployment_id, advisory_id), overdue = day > fix_by; `summary(day)` -> {day, open_exposures, overdue, exploited_open, risk}.
- Planner views: `planner_deployments()` {id:{criticality,windows,packages:{pkg:ver}}}, `planner_releases()` {pkg:[versions sorted numerically]}, `planner_advisories()` {id:{package,ranges,severity,exploited_day}}.
- `exposures(day, dep_ids=None, after=("", ""))` yields the same rows lazily and in order, for `GET /exposures`: take `limit + 1` to learn `has_more`.
- The engine trusts its callers: the HTTP layer validates and checks existence, duplicates and unknown releases first.

State: `deployments` {id: {team_id, criticality: [[from day, value], ...], windows, packages, last_scan_day}}, `releases` {package: {version: day}}, `advisories` {id: the section 7 record}, `exposures` {deployment id: {advisory id: {opened_day, fix_by}}} (open ones only). The index of advisories by package is rebuilt by `Engine(state)` and is not part of the state.

Tests: tests/test_versions.py, tests/test_exposure.py.

## W3 planner
`app/planner.py`: `plan(day, slots, deployments, exposures, releases, advisories) -> [{"deployment_id","package","version"}]`, pure.
Inputs: deployments {id:{criticality,windows,packages:{pkg:ver}}}; exposures = open section-9 dicts; releases {pkg:[versions]}; advisories {id:{package,ranges,severity,exploited_day}}.
Tests (tests/test_planner.py) assert strictly: rules 3 and 4, each upgrade closes at least one open exposure, count == min(slots, closable (deployment,package) pairs), inputs not mutated, large world < 1s. Quality: >= section-14 baseline only on worlds where all deployments share windows; strictly better on two constructed worlds. Any closing version is accepted (not necessarily the oldest).

### How the planner decides
Each exposed (deployment, package) gets the version that leaves the least weight open, counting exposures that version would itself open; on a tie, the newest. Those upgrades are then assigned to the slots of the next 10 days, respecting windows, to remove the most weight; the plan is what falls on today, topped up by weight so rule 4 holds.

Slots are the scarce resource: this lets a deployment that patches daily wait for one that patches weekly, and puts an exposure about to go overdue first. Future days are assumed to have today's slots.

- Bound: at most 800 upgrades enter the assignment; the rest are ranked by weight alone.
- Output is deterministic: integer arithmetic, ties broken by deployment id, then package.
- `PLAN_STRATEGY=starting` in the environment selects the section 14 policy, the reference for measurements. Default: `schedule`.
- Measured over 5 fresh simulated quarters: loss 52.0% to 63.9% below section 14, mean 56.4%. A plan at section 2's maximum (300 deployments x 30 packages, about 19,000 exposures) takes about 200 ms, 383 ms at worst. Details: `notes/stage-1/W3.md`.
