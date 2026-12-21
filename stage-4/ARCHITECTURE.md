# Architecture (stage 1) - test-facing interfaces

## Planner (W4)
`app/planner.py`: `plan(day, slots, deployments, exposures, releases, advisories) -> [{"deployment_id","package","version"}]`, pure.
deployments {id:{criticality,windows,packages:{pkg:ver}}}; exposures = open section-9 dicts; releases {pkg:[versions]}; advisories {id:{package,ranges,severity,exploited_day}}.
tests/test_planner.py asserts strictly rules 3 and 4 (every upgrade closes at least one open exposure; count == min(slots, closable (deployment,package) pairs); inputs not mutated; large world < 1s) and quality (>= the section-14 policy on one-day worlds with shared windows and fix_by past or >= 60 days away; strictly better on two constructed worlds). tests/test_http_plans.py checks the same rules over HTTP.

### Planner method (W4, measured results in notes/stage-1/W4.md)
`PLANNER_STRATEGY=baseline|better` (default better). baseline = section 14. better = per (deployment, package) pair, choose the released newer version with the best net gain (weight closed minus weight newly opened by landing in another advisory, valued over 7 days incl. x10 exploited and the x5 overdue step), oldest among equal-effect versions; fill slots with the highest-net pairs. Quarter simulation: lower loss than baseline on average at every slot level (-0.2% .. -7.5%), worse on 4 of 120 runs by at most 0.75%. Largest world plans in <= 0.3 s.
## W1 infrastructure (app/api.py, store.py, server.py, domain.py, admin.py)
- Single global lock; each state change = one journal line (`$DATA_DIR/journal.log`, fsync before the response). Record `{"t":"req","ops":[["put",coll,key,value]|["del",coll,key]],"idem":[caller,key,fp,status,body]|null,"day":N|null}`; `{"t":"load","snap":...}` after reset/import (journal rewritten atomically). Replay applies ops only: nothing is recomputed (plans included). Torn/garbage tail is truncated at start.
- State = collections of JSON values (`ctx.state.put/delete/get(copy)/peek(live, read-only)/items/keys/has/count`). Collections owned by W1: teams, deployments (base record + packages [] + last_scan_day None), tokens (token->caller), tokens_seen. Other collections are listed under Data model below. Errors from a handler (status>=400 or ApiError) roll back its ops.
- Request order in `Service.dispatch`: token 401, role 403, path ids 404 (deployment_id team-scoped, advisory_id), body JSON + `route.validate` 422, Idempotency-Key 422/replay/409 reuse, stale_time 409 (stored), handler. Highest day rises only on 200/201 of day-carrying routes. Idempotency scope = caller identity (feed/scanner/ops/team:<id>); fingerprint = method+path+params+canonical body.
- Export doc: {format, version, snapshot{data,day,idem}, checksum sha256}; anything altered -> 422.
- Decision: stdlib only (ThreadingHTTPServer), no dependencies.

## Performance (exposures)
`exposures.cache(state)` is a derived, never-journaled index (sorted open keys, by-deployment sets, parsed ranges by package, per-deployment summary contributions). It is rebuilt when `state.epoch` changes (load, replay, rollback) and updated incrementally by `on_change(state, day, deployment_id=|advisory_id=)`. GET /exposures pages by bisect; GET /summary recomputes only dirty deployments (all when the day or advisories change). Responses are serialised outside the global lock. Probe at full volume (50 concurrent): slowest request ~0.17 s.

## Data model (state collections; all JSON, journaled via put/delete)
- `teams` {team_id: {team_id}}; `tokens` {token: "feed"|"scanner"|"ops"|"team:<id>"} (current tokens only); `tokens_seen` {token: 1} (every token ever held, for token_taken).
- `deployments` {id: {deployment_id, team_id, criticality, windows, packages: [{package, version}] sorted by package, last_scan_day}}; replaced whole on scan/change.
- `releases` {package: {version: day}} (one record per package); `advisories` {id: {advisory_id, package, ranges, severity, likelihood, published_day, exploited_day}}.
- `exposures` {deployment_id + "\x00" + advisory_id: {deployment_id, advisory_id, package, version, opened_day, fix_by}}; `exploited`/`overdue` are derived on read. Exposure identity is (deployment, advisory): a version change that stays in range keeps opened_day/fix_by (decision D2).
- `plans` {str(day): {day, slots, upgrades}}, written once at planning time and never recomputed.
- Idempotency records live in `State.idem`, not in a collection; they are journaled with the request and exported.

### Planner (item C; notes/stage-2/C.md)
`app/planner.py` `plan(day, slots, deployments, exposures, releases, advisories, yanked, frozen)`, pure, packages keyed (ecosystem, name), versions in ecosystem order. Slots: plain upgrade = 1 slot; wren/heron/crane (package, version) = 1 slot for any number of deployments. `PLANNER_STRATEGY=baseline|better`. better = greedy slot opening by marginal net gain (weight closed minus weight newly opened, 7-day horizon) with a version class representative every deployment can reach; also compared with the baseline's plan. Quarter loss lower than baseline on average at every slot level (-0.9% .. -5.3%), worse on 4 of 60 runs by <=0.75%. Largest world plans in <0.5 s. `plans.py` only builds the inputs.

## Stage 3: via and the past (H2/H3)
- `app/history.py`: journaled collections `exp_hist` (one record per interval an exposure was open, with
  [from_day, version, via] segments), `dep_hist` (scan and change records per deployment; a scan equal to the
  one before stores `packages: null`), `hist_meta` (`floor` = highest day of an imported document). The `Hist`
  index (sorted instance keys, per-deployment bisect arrays) is derived and rebuilt when `state.epoch` changes.
  No per-day snapshots, so memory grows with changes, not with days.
- Live `exposures` records carry `via` and `h` (their `exp_hist` instance). `via` = top-level run packages
  reaching the package over `catalog.requires_of` edges of the RUNNING releases between run packages of one
  ecosystem (ranges ignored, D1); recomputed whenever a deployment is synced.
- as_of is validated by `history.parse_as_of` (canonical digits, floor <= as_of <= highest day) after the
  other query checks; answers are computed from history only, summary cached per (history, advisories) version.
- Invariants: an instance is open at D iff opened_day <= D < closed_day; at most one instance of a pair is open
  at a time. Import of a document without `hist_meta` (stage 1/2) is seeded by `history.seed`; reset writes
  `hist_meta`. `State.rollback` bumps the epoch only when something was written.
### Planner with requirements (H4; notes/stage-3/H4.md)
`app/planner.py` plan(..., releases {(eco, name): [{"version", "requires"}]}, ...). Rule 3 consistency checked on the deployment's final state; sets found by a bounded repair search; better = bundle greedy by value per newly opened slot, rule-4 fill, compared with the stage-3 starting policy on small worlds. Quarter loss lower than the policy on average at every slot level (-3.1% at 2 slots, -0.1% at 15), worse on 3 of 60 runs by <= 0.36%. Full volume plan 0.26 s (0.35 s over HTTP).
