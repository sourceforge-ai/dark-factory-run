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
Tests: tests/test_versions.py, tests/test_exposure.py (stubs raise NotImplementedError).

## W3 planner
`app/planner.py`: `plan(day, slots, deployments, exposures, releases, advisories) -> [{"deployment_id","package","version"}]`, pure.
Inputs: deployments {id:{criticality,windows,packages:{pkg:ver}}}; exposures = open section-9 dicts; releases {pkg:[versions]}; advisories {id:{package,ranges,severity,exploited_day}}.
Tests (tests/test_planner.py) assert strictly: rules 3 and 4, each upgrade closes at least one open exposure, count == min(slots, closable (deployment,package) pairs), inputs not mutated, large world < 1s. Quality: >= section-14 baseline only on worlds where all deployments share windows; strictly better on two constructed worlds. Any closing version is accepted (not necessarily the oldest).
