# Stage 1 ledger (exposure) - acting Lead: shateelion/lead-backup

Spec: C:\dev\dark-factory\challenges\exposure\spec\stage-1.md (section numbers below = spec sections).
Stack decision: Python 3 stdlib only (no pip at run time), threaded HTTP server, one global lock, append-only fsynced journal under /data (volume), replayed at start. Folder: stage-1/ (app/, tests/, Dockerfile, RUN.md, ARCHITECTURE.md).

## Requirements
R1  (§1.1) A deployment runs exactly what its latest scan reported; nothing else changes it (plans don't).
R2  (§1.2) Exposed to advisory exactly while it runs the advisory's package at a version inside one of its ranges.
R3  (§1.3) Plan upgrades only deployments whose windows include plan day (day mod 7 in windows), only packages the deployment runs, only to a released version newer than the running one; at most `slots` upgrades; at most one per (deployment, package).
R4  (§1.4) Plan has fewer than slots upgrades only when no further allowed upgrade would close an open exposure.
R5  (§1.5) fix_by set at exposure open, never changes (change of criticality/windows doesn't move it).
R6  (§1) Days integers, exact arithmetic. Teams/deployments exist before reference.
R7  (§2) HTTP service, Dockerfile, RUN.md; started with -e PORT=<port>; no outbound at runtime; Dockerfile builds with no manual setup.
R8  (§2) Limits: 2 vCPU, 3 GiB, healthy within 60 s, 50 concurrent, volume 20 teams/300 deployments/100 packages/3000 releases/600 advisories/30 packages per deployment/180 days; per-request 1 s (10 s for /_test/reset and /_test/import).
R9  (§2) State survives restart incl. SIGKILL: every response sent stays true (journal fsync before responding). Disk kept across restart.
R10 (§3) Every state-changing request carries `day` integer >= 0 (bool is not integer); day from request, never clock.
R11 (§3) day < highest accepted day -> 409 stale_time, no change. Highest accepted day rises only with a 200/201 response. Equal day is fine.
R12 (§3) Day d in windows when d mod 7 in windows.
R13 (§3) Version = MAJOR.MINOR.PATCH, each 0..999999999 (<=9 digits), no leading zeros ("0" ok), nothing else; compared numerically (1.10.0 > 1.9.0). Else 422 validation_failed.
R14 (§3) Range {introduced: version|null, fixed: version|null} (both keys required); v inside when (introduced null or v>=introduced) and (fixed null or v<fixed); both versions => introduced < fixed (strict) else 422.
R15 (§3) Package name ^[a-z0-9][a-z0-9-]{0,63}$ ; ids ^[A-Za-z0-9_.:-]{1,64}$ ; ordering by plain string char compare.
R16 (§4) GET /health 200 when ready.
R17 (§4) Errors {"error":{"code","message"}}; malformed body/missing field/wrong type/out of range = 422 validation_failed; unknown field in body or nested object = 422; unknown id in path = 404 not_found.
R18 (§4) Check order, first failure wins: token(401) -> permission(403) -> path ids(404) -> body(422) -> repeated key (§12) -> stale_time(409) -> state needed (other 409/404).
R19 (§4) POST /_test/reset replaces all state, 204; invalid body 422 and changes nothing. Ids/tokens unique non-empty strings; criticality int 1..5; windows non-empty distinct ints 0..6; deployment team_id must be a listed team; feed/scanner/ops tokens strings. After reset highest day=0, no releases/advisories/scans/plans/changes/new tokens/idempotency records.
R20 (§5) Every endpoint except /health and /_test/* needs Bearer token; missing/unknown -> 401 unauthenticated; known but not allowed -> 403 forbidden. Roles: feed (releases, advisories, exploited), scanner (scans), team (read own deployments and exposures), ops (plans, changes, tokens, read all deployments/exposures/advisories, summary).
R21 (§5) Another team's deployment is 404 not_found for a team (not 403). Unknown deployment 404 for ops.
R22 (§5) POST /tokens (ops) {team_id, token, day} + exactly one of role/feed/scanner naming what to replace: body names exactly one of `role`, `feed` or `scanner`, and `team_id`; anything else 422. Answer 200 {"token":{"team_id","day"}} without repeating token. Unknown team 404. Token that any caller holds or has held -> 409 token_taken (includes reset tokens, previously replaced tokens, ops/feed/scanner tokens, same token as current). Old token becomes unknown (401), new token acts as that caller. Keys are per caller not per token. (shape: see D1)
R23 (§6) POST /releases (feed) {package,version,day} -> 201 {"release":{package,version,day}}; duplicate package+version 409 already_released. Package exists once it has a release.
R24 (§7) POST /advisories (feed) {advisory_id,package,ranges(1..10),severity 0..100,likelihood 0..1000,day} -> 201 {"advisory":{..., published_day, exploited_day:null}}; package need not have a release; known id 409 already_exists. Creation opens exposures for deployments already running package in range (opened_day = request day).
R25 (§7) POST /advisories/{id}/exploited (feed) {day} -> 200 advisory with exploited_day=day; already flagged 409 already_exploited; unknown advisory 404. GET /advisories/{id} (ops) -> {"advisory":{...}}.
R26 (§8) POST /deployments/{id}/scans (scanner) {day, packages:[{package,version}]} -> 200 {"deployment":{...}}; list REPLACES everything; empty list = runs nothing; duplicate package in list 422; unreleased package+version 409 unknown_release. Scan opens exposures that start to hold, closes those that stop holding, on scan day. Unchanged ones keep opened_day/fix_by.
R27 (§8) GET /deployments/{id} (team own, ops) -> {"deployment":{deployment_id,team_id,criticality,windows,packages (sorted by package name),last_scan_day (null before first scan)}}. windows in the stored order given (or as given in change).
R28 (§8) POST /deployments/{id}/changes (ops) {day, criticality?, windows?} at least one of the two else 422; validated as §4; from change day on the deployment has new values (record, weights, later plans). Does not move fix_by of open exposures. Returns 200 {"deployment":{...}}.
R29 (§9) Exposure object {deployment_id,advisory_id,package,version,opened_day,fix_by,exploited,overdue}; version = version deployment runs; fix_by = opened_day + 7 (sev>=90) / +30 (70-89) / +90 (40-69) / +180 (<40); exploited true once advisory has exploited_day; overdue true when highest accepted day > fix_by.
R30 (§9) Exposure closes the day it stops holding; if it later holds again it is a NEW exposure (new opened_day/fix_by). Changed scanned version that stays in range for the same advisory: exposure continues? [D2: an exposure is (deployment, advisory); version shown is the currently run version; opened_day kept while it keeps holding].
R31 (§9) GET /exposures -> {"exposures":[...],"has_more":bool}; open ones in deployment_id then advisory_id string order; team sees only own, ops all; query: deployment_id (unknown or another team's to a team -> 404), limit 1..500 default 100 (else 422, also non-integer), after "<dep>/<adv>" (two ids joined by '/', else 422) continues strictly after it. has_more true iff more remain.
R32 (§10) POST /plans (ops) {day, slots 0..1000} -> 201 {"plan":{day,slots,upgrades:[{deployment_id,package,version}]}}; one plan per day, repeat day with a different key -> 409 already_planned. Plan follows R3, R4. A plan changes nothing a deployment runs. Teams carry out the plan upgrades on the plan day and the scanner then reports the result (a scan is a separate request).
R33 (§10) An upgrade closes an exposure when the advisory's ranges do not contain the upgrade's version. Plan upgrade version must be a released version newer than running one; closes at least one open exposure (R4 wording: no further upgrade that would close).
R34 (§11) weight(d) = criticality(on d) x severity x (10 if exploited_day <= d else 1) x (5 if d > fix_by else 1).
R35 (§11) GET /summary (ops) -> {"day","open_exposures","overdue","exploited_open","risk"} as of highest accepted day; risk = sum weights on that day.
R36 (§11) Quarter loss = sum over days of weights of exposures holding after the day's plan is carried out (planner quality metric; baseline is the §14 policy; goal: strictly lower loss than baseline).
R37 (§12) Idempotency-Key header (1..200 chars; missing/invalid 422) required on POST /releases, /advisories, /advisories/{id}/exploited, /deployments/{id}/scans, /deployments/{id}/changes, /tokens, /plans. Keys scoped to caller identity (feed/scanner/ops/team), not token; survive token change. Same key+same body returns first response (status+body) incl. refusals, changes nothing. Same key with different body or different path -> 409 idempotency_key_reuse. Repeat recognised before stale_time. Body equality is semantic JSON (key order irrelevant).
R38 (§12) Idempotency records survive restart.
R39 (§13) GET /_test/export returns JSON document; POST /_test/import restores everything (teams, deployments, tokens, releases, advisories, scans, changes, new tokens, exposures, plans, highest day, idempotency records); 204. After import behaves as the exporter would. Import of a doc not produced by the service -> 422, no change. Export must finish within 1 s and import 10 s at full volume.
R40 (§2) Concurrent safety: 50 in flight; responses never inconsistent (serialize state changes).
R41 /_test endpoints take no Authorization.
R42 Authorization header formats: "Bearer <token>" only; other schemes/missing -> 401.

## Decisions (resolve ambiguity; record reason)
D1  /tokens body (taken from the supplied sample test and world_1.py): {"token","day"} plus EXACTLY ONE of `role` ("feed" or "scanner") or `team_id` (a team). Both, neither, other role value, extra field -> 422. Unknown team_id -> 404. Response for a role: {"token":{"role":"feed","day":N}}; for a team {"token":{"team_id":T,"day":N}} (spec example). Ops token cannot be replaced via this endpoint.
D2  Exposure identity is (deployment, advisory). While it keeps holding, opened_day/fix_by are kept even if the deployment's version changes within range; `version` reflects the version currently run.
D3  Exposure open day = the request day of the advisory or scan that makes rule 2 start to hold.
D4  Stack: Python stdlib; planner may use the §14 policy as baseline then improve (R36).

## Work items
| ID | Req | Builder | Test author | Files | depends-on | Status | Last commit |
|---|---|---|---|---|---|---|---|
| W1 | R7,R8,R9,R16-R22,R37-R42 (server, auth, order, reset, tokens, idempotency, journal, export/import) | implementer | test-writer | stage-1/app/server.py, store.py | - | tests done | a13aac2 (tests) |
| W2 | R10-R15,R23-R28 (versions, releases, advisories, scans, deployments, changes) | implementer-2 | verifier | stage-1/app/domain.py, versions.py | W1 skeleton | not started | |
| W3 | R29-R31,R34,R35 (exposures, listing, summary) | implementer | implementer-2 | stage-1/app/exposures.py | W2 | not started | |
| W4 | R3,R4,R32,R33,R36 (plans) | planner | test-writer | stage-1/app/planner.py | W3 | not started | |
| W5 | R7,R8 (Dockerfile, RUN.md, ARCHITECTURE.md, full checks) | verifier | implementer-2 | stage-1/Dockerfile, RUN.md, ARCHITECTURE.md | W1 | not started | |

## Additions from test-writer's independent list (merged)
R43 Refused requests (422/404/409 other than success) never raise the highest accepted day; scan refused with unknown_release is atomic (nothing changes).
R44 Unknown query parameter on GET /exposures -> 422 (decision D5).
R45 Concurrent requests with the same idempotency key produce one effect; 50 concurrent duplicate release/plan/token claims give exactly one success.
R46 Reset also clears idempotency records, replaced-token history and plans; day back to 0.
R47 Id/package regex boundary cases (64 vs 65 chars, trailing newline rejected: use fullmatch, not $).
R48 Tie-breaking and ordering by plain string compare ("A10" < "A2", uppercase before lowercase).
D5 Unknown query parameter on GET /exposures: 422 validation_failed.

## Conventions from W1 tests (a13aac2)
D6 Idempotency: responses produced before the key check (401, 403, path 404, body 422, key 422) are neither stored nor consume the key; responses after it (stale_time, state 404/409, 200/201) are stored and replayed. Valid key: printable ASCII 0x20-0x7E, 1..200 chars. Same key different body/path -> 409 idempotency_key_reuse.
D7 Journal: $DATA_DIR/journal.log, one JSON object per line; torn/garbage last line ignored at start. Replay must not recompute plans (bounded restart).
D8 Export carries a checksum; altered export -> 422, no change. JSON nested thousands deep -> 422. Path ids percent-decoded.
D9 Entry `python -m app`, env PORT, DATA_DIR (default /data). Tests: cd stage-1; python -m unittest tests.test_http_infra.
D10 W2 tests authored by verifier (implementer is on the critical path W1).
