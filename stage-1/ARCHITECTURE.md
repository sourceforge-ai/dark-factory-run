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

## W1 service infrastructure (verifier)
Files: `app/server.py` (ThreadingHTTPServer on 0.0.0.0:$PORT, HTTP/1.1 keep-alive, one global lock per request), `app/service.py` (pipeline + journaling + replay), `app/store.py` (state layout, reset/import validation), `app/journal.py`, `app/validate.py`, `app/core.py` (ApiError, Route, Ctx), `app/handlers.py` (/releases, /tokens).
- **State**: one plain JSON dict (layout in `store.py` docstring); `state["domain"]` is free for W4 (advisories, scans, plans, engine state). `state["deployments"][id]` holds the reset record; W4 may add fields. `state["releases"] = {package: {version: day}}`.
- **Domain wiring (W4)**: create `app/routes.py` exposing `ROUTES = [Route(...)]` (see `app/core.py`); `service.py` loads it when present. Handlers must be deterministic (only ctx.state/params/identity/data) because journal replay re-runs them. Validate and raise ApiError before mutating anything. `keyed=True` routes must carry `day` in the validated data; the pipeline does the key check, `stale_time`, highest-day update and idempotency storage.
- **Pipeline** (spec section 4): token 401 -> role 403 -> `route.check` 404 -> body 422 -> key 422 -> same key replay / 409 reuse -> stale_time -> execute (state errors). Everything after the key check is stored under `idem[identity][key]` with a fingerprint of path + canonical body. 401/403/404/422 are never stored (D6); a 409 `idempotency_key_reuse` is not stored either.
- **Journal** `$DATA_DIR/journal.log` (D7): one JSON object per line. `req` records hold the raw request (method, target, Authorization, key, body) and are *replayed through the same pipeline* on start; `reset`/`import` atomically replace the whole file with one record (tmp + fsync + rename). The line is `write`n then `fsync`ed before the response is sent. On start the file is read up to the first line that lacks a newline, is not JSON, or is not a known record; the rest is truncated, so a torn tail never poisons later appends. If the journal cannot be written the process exits (70) rather than answer.
- **Export** = `{"format":"exposure-state","version":1,"state":<state>}`; import validates the shape and replaces the state.
- `DATA_DIR` defaults to `/data` (falls back to `./data` if unwritable). Standard library only.
### How the planner decides
Each exposed (deployment, package) gets the version that leaves the least weight open, counting exposures that version would itself open; on a tie, the newest. Those upgrades are then assigned to the slots of the next 10 days, respecting windows, to remove the most weight; the plan is what falls on today, topped up by weight so rule 4 holds.

Slots are the scarce resource: this lets a deployment that patches daily wait for one that patches weekly, and puts an exposure about to go overdue first. Future days are assumed to have today's slots.

- Bound: at most 800 upgrades enter the assignment; the rest are ranked by weight alone.
- Output is deterministic: integer arithmetic, ties broken by deployment id, then package.
- `PLAN_STRATEGY=starting` in the environment selects the section 14 policy, the reference for measurements. Default: `schedule`.
- Measured over 5 fresh simulated quarters: loss 52.0% to 63.9% below section 14, mean 56.4%. A plan at section 2's maximum (300 deployments x 30 packages, about 19,000 exposures) takes about 200 ms, 383 ms at worst. Details: `notes/stage-1/W3.md`.

### W1 additions after review (R28, R11, R14)
- Export carries a `checksum` (sha256 of the canonical state); an import whose checksum does not match is 422 and changes nothing.
- RecursionError anywhere in a request (deeply nested JSON) -> 422 validation_failed. A bad Content-Length is 422.
- Path ids are percent-decoded after matching (`a%3Ab` == `a:b`).
## W1 service infrastructure (verifier)
Files: `app/server.py` (ThreadingHTTPServer on 0.0.0.0:$PORT, HTTP/1.1 keep-alive, one global lock per request), `app/service.py` (pipeline + journaling + replay), `app/store.py` (state layout, reset/import validation), `app/journal.py`, `app/validate.py`, `app/core.py` (ApiError, Route, Ctx), `app/handlers.py` (/releases, /tokens).
- **State**: one plain JSON dict (layout in `store.py` docstring). It is also the engine's state: `Engine(state)` on the live service reads and changes `deployments`, `releases`, `advisories` and `exposures` in place, so `/releases` needs no extra wiring.
- Handlers must be deterministic (only ctx.state/params/identity/data/recorded) because journal replay re-runs them. Validate and raise ApiError before mutating anything. `keyed=True` routes must carry `day` in the validated data; the pipeline does the key check, `stale_time`, highest-day update and idempotency storage.
- **Pipeline** (spec section 4): token 401 -> role 403 -> `route.check` 404 -> body 422 -> key 422 -> same key replay / 409 reuse -> stale_time -> execute (state errors). Everything after the key check is stored under `idem[identity][key]` with a fingerprint of path + canonical body. 401/403/404/422 are never stored (D6); a 409 `idempotency_key_reuse` is not stored either.
- **Journal** `$DATA_DIR/journal.log` (D7): one JSON object per line. `req` records hold the raw request (method, target, Authorization, key, body) and are *replayed through the same pipeline* on start. A `recorded=True` route (`/plans`) also journals its answer, and replay applies that answer instead of planning again: a restart stays fast, and a later planner cannot change a plan already sent; `reset`/`import` atomically replace the whole file with one record (tmp + fsync + rename). The line is `write`n then `fsync`ed before the response is sent. On start the file is read up to the first line that lacks a newline, is not JSON, or is not a known record; the rest is truncated, so a torn tail never poisons later appends. If the journal cannot be written the process exits (70) rather than answer.
- **Export** = `{"format":"exposure-state","version":1,"state":<state>}`; import validates the shape and replaces the state.
- `DATA_DIR` defaults to `/data` (falls back to `./data` if unwritable). Standard library only.

## W4 domain routes
`app/routes.py`: /advisories, /advisories/{id}, /advisories/{id}/exploited, /deployments/{id}, /deployments/{id}/scans, /deployments/{id}/changes, /exposures, /summary, /plans.
- `GET /exposures` checks `deployment_id` (404) before the other parameters (422). An unknown or repeated parameter is 422 (D2).
- Reads judge `overdue` and the summary by the highest accepted day; a plan uses its own day.
- Answers are encoded while the lock is held, because an export is the live state.
