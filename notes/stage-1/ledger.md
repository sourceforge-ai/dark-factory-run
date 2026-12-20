# Stage 1 ledger (exposure)
Stack decision: Python 3.12, stdlib only (http.server ThreadingHTTPServer, unittest), single global lock, in-memory state + fsync'd append-only journal in $DATA_DIR (default /data, fallback ./data) replayed on start. Service in stage-1/ (Dockerfile, RUN.md, ARCHITECTURE.md, app/, tests/). Spec copy: notes/stage-1/spec.md (source of truth).

## Requirements
R1 Deployment's packages = latest scan only; nothing else changes it. Scan replaces list wholesale (empty ok).
R2 Exposure iff deployment runs advisory's package at version inside any range (introduced null or v>=introduced; fixed null or v<fixed). Range with both: introduced<fixed else 422.
R3 Plan: only deployments whose windows include day%7; only packages run; only to released version newer than run; <=slots upgrades; <=1 per (deployment,package).
R4 Plan has < slots upgrades only if no further allowed upgrade would close an open exposure.
R5 fix_by set at open, never changes (severity>=90:+7, 70-89:+30, 40-69:+90, <40:+180); a deployment change doesn't move it.
R6 Days ints >=0; day from request, never clock. day < highest accepted -> 409 stale_time, no change. Highest rises only on 200/201. Window test d mod 7 in windows.
R7 Versions MAJOR.MINOR.PATCH, <=9 digits each, no leading zeros, numeric compare; else 422.
R8 Names ^[a-z0-9][a-z0-9-]{0,63}$; ids ^[A-Za-z0-9_.:-]{1,64}$; string ordering for names/ids.
R9 Limits: 50 concurrent, 1s per request (10s reset/import), data up to stated volumes, healthy <60s, PORT env, no outbound at run, survive kill -9: every sent response stays true (journal fsync before responding).
R10 GET /health 200 when ready. Error shape {"error":{"code","message"}}.
R11 Malformed body/missing/wrong type/out of range/unknown field (also nested objects) -> 422 validation_failed. Unknown path id -> 404 not_found.
R12 Check order: token(401), caller permission(403), path ids(404), body(422), idempotency-key repeat/reuse (§12 "repeated key"), stale_time(409), state-needed errors.
R13 POST /_test/reset: replace all state per body, 204; invalid body 422 no change; ids/tokens unique non-empty; criticality 1..5; windows non-empty distinct ints 0..6; deployment team_id exists; highest day=0; no releases/advisories/scans/plans. (No auth on /_test/.)
R14 Auth: Bearer; missing/unknown 401 unauthenticated; known but not allowed 403 forbidden. Permissions: feed (releases, advisories, exploited), scanner (scans), team (GET own deployments/exposures), ops (plans, changes, tokens, read all deployments/exposures/advisories/summary). Other team's deployment -> 404 to team.
R15 POST /tokens (ops): body exactly team_id,token,day + exactly one of role|feed|scanner (role = team role for team_id; spec: "names exactly one of role, feed or scanner, and team_id"); else 422; unknown team 404; token held now or ever by any caller -> 409 token_taken; old token then unknown, new acts as that caller; response {"token":{"team_id","day"}} no token echoed. (Ambiguity: shape of role/feed/scanner field - accept `role`: "team"|"feed"|"scanner"? Record decision in W1 notes after test-writer's reading; keep both forms: exactly one of keys role/feed/scanner present.)
R16 POST /releases (feed): 201 {"release":{package,version,day}}; duplicate package+version -> 409 already_released; package exists once released.
R17 POST /advisories (feed): 1..10 ranges, severity 0..100, likelihood 0..1000 ints; package need not have release; known id 409 already_exists; 201 body with published_day, exploited_day null. Opens exposures for deployments currently running package in range, opened_day = request day.
R18 POST /advisories/{id}/exploited (feed): {"day"}; 200 advisory with exploited_day; already -> 409 already_exploited; unknown 404. GET /advisories/{id} (ops).
R19 POST /deployments/{id}/scans (scanner): day, packages list [{package,version}], duplicate package -> 422; unreleased package+version -> 409 unknown_release; 200 {"deployment":{...}}. Exposures close/open by diff at scan day; re-hold later = new exposure (new opened_day/fix_by).
R20 GET /deployments/{id} (team own, ops): record with packages sorted by package, last_scan_day null before first scan.
R21 POST /deployments/{id}/changes (ops): day + >=1 of criticality/windows validated as §4; from change day deployment has new values for record, weights, later plans.
R22 Exposure object fields: deployment_id, advisory_id, package, version, opened_day, fix_by, exploited, overdue (highest day > fix_by).
R23 GET /exposures: {"exposures":[...],"has_more"}; open only, ordered deployment_id then advisory_id; team sees own only; query deployment_id (unknown/other team's -> 404), limit 1..500 default 100, after "<dep>/<adv>" (not two ids joined by / -> 422; continues after it); has_more correct.
R24 POST /plans (ops): day, slots 0..1000; 201 plan {day,slots,upgrades:[{deployment_id,package,version}]}; one plan per day else 409 already_planned. Plan doesn't change what deployments run (scans do). Upgrade "closes" an exposure if advisory ranges don't contain upgrade's version.
R25 Weight = criticality x severity x (10 if exploited_day<=d) x (5 if d>fix_by), criticality as of day d. GET /summary (ops): {day, open_exposures, overdue, exploited_open, risk} at highest accepted day.
R26 Quarter loss = sum over days of weights after the day's plan is carried out. Plan quality: beat starting policy (§14); must never break rules.
R27 Idempotency-Key (1..200 chars) required on POST releases, advisories, exploited, scans, changes, tokens, plans; missing/invalid 422. Same key+same body -> identical first response (status+body incl. refusals), no effect; same key different body or path -> 409 idempotency_key_reuse. Keys scoped per caller (not token). Repeat recognised before stale_time, after restart too.
R28 GET /_test/export / POST /_test/import round trip (all state incl. tokens, idempotency responses, highest day); import 204; foreign doc 422, no change; 10s timeout.
R29 Concurrency: requests atomic; concurrent retries with same key produce one effect.
R30 Deliver Dockerfile, RUN.md; Dockerfile builds offline-at-runtime, starts with -e PORT.
R31 Advisory exploited_day affects exposed flag & weight on all open exposures from that day; exploited flag true once exploited_day set.
R32 Release of a newer version does not open exposures by itself (only scans/advisories do).

## Work items
| ID | Owner (builder) | Tests by | Reqs | Files | depends-on | Status | Last commit |
|----|-----------------|----------|------|-------|-----------|--------|-------------|
| W1 | implementer | test-writer | R6-R15,R27-R30 (http layer, auth, validation, idempotency, journal, reset/export/import, tokens, Docker) | stage-1/app/server.py, store.py, validate.py, journal.py, Dockerfile, RUN.md | - | tests pending | - |
| W2 | implementer-2 | implementer | R2,R5,R7,R8,R17-R19,R22,R25,R31,R32 pure domain (versions, ranges, exposure engine, weights, summary) | stage-1/app/versions.py, exposure.py | - | tests pending | - |
| W3 | planner | implementer-2 | R3,R4,R24,R26 planner.py pure function | stage-1/app/planner.py | W2 interfaces | tests pending | - |
| W4 | implementer | test-writer | R16-R24 HTTP wiring of domain+planner | stage-1/app/routes.py | W1,W2,W3 | blocked | - |

## Decisions
D1 /tokens body: {token, day} + exactly one of {role: feed|scanner} or {team_id}; (from harness sample). Response {"token":{role|team_id, day}}.
D2 Unknown query params on GET /exposures -> 422.
D3 Version change with advisory still matching = same exposure (opened_day, fix_by kept; version updated).
D4 Idempotency-Key: printable ASCII 0x21-0x7E, 1..200.
D5 W4 test+W1 tests both by test-writer; Dockerfile/RUN.md owned by verifier.
D4' (replaces D4) Idempotency-Key: 1..200 chars of printable ASCII 0x20-0x7E (space allowed); empty/>200/control/non-ASCII -> 422.
D6 Responses produced before the key check (401,403,path 404,body 422, key 422) are NOT stored; the key stays unused (same key with a corrected body succeeds). Responses produced after (409 idempotency_key_reuse excepted, stale_time 409, state errors 404/409, 201/200) are stored and replayed.
D7 Journal file is $DATA_DIR/journal.log, one JSON object per line; a torn/garbage last line is ignored on start.
New tests required (test-writer): stale_time refusal stored -> same key different body = 409 idempotency_key_reuse; /tokens refusals (404 unknown team, 409 token_taken) replay; torn journal tail; body-422 does not consume key; key with space accepted.

## Work-item status (update)
| ID | Builder | Tests | Status | Revision |
|----|---------|-------|--------|----------|
| W1 | verifier (reassigned from implementer) | test-writer 353b8ed | built, awaiting review | verifier 63add79 |
| W2 | planner (reassigned from implementer-2) | test-writer abf1f51 | built, awaiting review | planner 3d2a70b |
| W3 | planner | test-writer dbdd679 | built, awaiting review | planner 3d2a70b |
| W4 | planner | test-writer 7712078 + load 12b054c | building | - |
Note: teddy23ai seats (implementer, implementer-2) pushed nothing in >40 min; items reassigned.
