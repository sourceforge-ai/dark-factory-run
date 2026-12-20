# Stage 1 — test-writer's independent requirement list (written from the spec only)

IDs: R-<section>.<n>

## Rules (§1)
- R1.1 Deployment's packages = latest scan only; nothing else (plan, change, token) alters them.
- R1.2 Exposed iff deployment runs advisory package at version inside any range.
- R1.3 Plan upgrades only deployments whose windows include plan day (day mod 7), only packages deployment runs, only to released version strictly newer than current.
- R1.4 Plan upgrades <= slots; at most one per (deployment, package).
- R1.5 Plan has fewer than slots only if no further allowed upgrade would close an open exposure (so every allowed exposure-closing upgrade must be used up to slots). Upgrade target must be a version that closes something? (rule 3 allows any newer release; rule 4 maximality).
- R1.6 fix_by fixed at open; never changes (even on criticality change, exploited flag).

## Days & versions (§3)
- R3.1 `day` int >=0 on every state-changing request; bool/float/string/negative -> 422.
- R3.2 day < highest accepted day -> 409 stale_time, nothing changes; equal day OK.
- R3.3 Highest day rises only on 200/201 (refusals e.g. 409/422/404 do not raise it).
- R3.4 day d in windows iff d mod 7 in windows.
- R3.5 Version grammar: 3 ints, <=9 digits, no leading zeros ("0" ok), no extra text/spaces/prefix "v"/negatives/"1.2"/"1.2.3.4"; non-string -> 422.
- R3.6 Numeric comparison (1.10.0 > 1.9.0; 999999999 max).
- R3.7 Range {introduced, fixed}: both keys required (null allowed); inside iff (intro null or v>=intro) and (fixed null or v<fixed); when both versions, introduced < fixed strictly (equal -> 422).
- R3.8 Package name regex ^[a-z0-9][a-z0-9-]{0,63}$; ids regex ^[A-Za-z0-9_.:-]{1,64}$ (boundary 64/65, bad chars -> 422). Id in path invalid but unknown -> 404 (unknown id in path).
- R3.9 String orderings are plain char comparisons (codepoint; uppercase before lowercase, etc.).

## Runtime contract (§4)
- R4.1 GET /health 200 (no auth).
- R4.2 Error shape {"error":{"code","message"}}.
- R4.3 Malformed JSON/missing/wrong type/out-of-range -> 422 validation_failed; unknown extra field in body or nested object -> 422.
- R4.4 Unknown path id -> 404 not_found.
- R4.5 Check order: token(401) -> role/permission(403) -> path ids(404) -> body(422) -> repeated key(§12: idempotency header 422 / replay / reuse 409) -> stale_time 409 -> state errors (409 etc.).
- R4.6 POST /_test/reset body per spec, 204; replaces all state; highest day 0; no releases/advisories/scans/plans; invalid body (dup ids/tokens, empty strings, criticality out of 1..5, windows empty/dup/out of 0..6, deployment team unknown, missing tokens, extra fields) -> 422, state unchanged.
- R4.7 Reset also clears idempotency records, issued tokens (new tokens revoked, original tokens back).
- R4.8 /_test/* needs no auth.

## Callers (§5)
- R5.1 Missing header/non-Bearer/unknown token 401 unauthenticated (all endpoints but /health, /_test/).
- R5.2 Known token wrong role 403 forbidden. Matrix: feed: releases, advisories, exploited; scanner: scans; team: GET own deployment, GET /exposures; ops: plans, changes, tokens, GET advisories, GET any deployment, GET exposures, GET summary. Everything else 403.
- R5.3 Team asking for another team's deployment -> 404 (not 403). Ops sees all.
- R5.4 Auth check precedes path/body checks (wrong role + bad body -> 403; 401 beats 403).
- R5.5 POST /tokens: body exactly one of role/feed/scanner + team_id (+token, day); feed/scanner semantic: `{"feed":true,...}`? — AMBIGUOUS: shape of `role`,`feed`,`scanner` values (ask lead). Anything else -> 422. Unknown team 404. Token held now or ever (any caller, incl. reset-tokens, feed/scanner/ops, replaced tokens) -> 409 token_taken. After: old token 401, new token acts as caller. Response {"token":{"team_id","day"}} without token. Token must be non-empty string.
- R5.6 Replacing a token of team/feed/scanner keeps idempotency keys of that caller.

## Releases (§6)
- R6.1 201 {"release":{package,version,day}}; package name & version validation.
- R6.2 Same package+version -> 409 already_released (even with different day / different key).
- R6.3 Release makes package exist; versions per package independent.

## Advisories (§7)
- R7.1 201 shape incl. published_day = day, exploited_day null.
- R7.2 ranges 1..10 (0 and 11 -> 422); severity int 0..100; likelihood int 0..1000 (boundaries both sides; bool/float rejected).
- R7.3 Package need not be released.
- R7.4 Known advisory_id -> 409 already_exists.
- R7.5 POST exploited: 200 with exploited_day=day; second -> 409 already_exploited; unknown id 404; body only `day`.
- R7.6 GET /advisories/{id} ops only; 404 unknown; feed/scanner/team 403.
- R7.7 Publication opens exposures for deployments already running vulnerable version (opened_day = advisory day, §9).

## Scans / deployments (§8)
- R8.1 Scan replaces whole package list; empty list = nothing; response {"deployment":{...}}.
- R8.2 Package listed twice (even with different versions) -> 422; missing/extra fields 422; >30 packages -> 422 (limit 30).
- R8.3 Unreleased package+version -> 409 unknown_release (validation before state; nothing changes — atomic, no partial replace).
- R8.4 GET deployment: fields; packages sorted by package name; last_scan_day null before first scan, set to scan day.
- R8.5 team own / ops; other team 404; unknown 404.
- R8.6 POST changes: day + at least one of criticality(1..5)/windows(non-empty distinct 0..6); neither -> 422; applies from change's day; doesn't move fix_by of open exposures; later weights use new criticality; later plans use new windows.
- R8.7 Scanner/scan path: unknown deployment 404.

## Exposures (§9)
- R9.1 Opens on scan day (when scanned version in range) or advisory publication day; closes when no longer holds (scan removes/changes pkg, upgrade out of range).
- R9.2 Reopening after close = new exposure with new opened_day and new fix_by.
- R9.3 fix_by = opened_day + 7 (sev>=90), 30 (70..89), 90 (40..69), 180 (<40); boundary at 90/89/70/69/40/39.
- R9.4 exploited true once advisory flagged (also for already-open exposures); overdue iff highest accepted day > fix_by (strict).
- R9.5 Exposure fields exactly: deployment_id, advisory_id, package, version (version deployment runs), opened_day, fix_by, exploited, overdue.
- R9.6 Scan changing version within still-vulnerable range keeps exposure open (same opened_day, fix_by) with updated version? (version = currently run) — rule 5 fix_by unchanged. (Flag ambiguity: same exposure or new? assume same since holds continuously.)
- R9.7 GET /exposures: order deployment_id then advisory_id (string compare); has_more; team sees only own; ops all.
- R9.8 Query: deployment_id filter (unknown or other team's -> 404 for team; unknown -> 404 for ops); limit 1..500 default 100 (0, 501, non-int -> 422); after "<dep>/<adv>" two ids joined by `/` (else 422), continue strictly after; pagination loop covers all with no dup/skip; has_more exactly when more remain.
- R9.9 Unknown query param -> 422? (probably; ask).
- R9.10 Same scan day opening+closing consistent; advisory with several ranges any match.

## Plans (§10)
- R10.1 POST /plans ops; 201 shape {day,slots,upgrades:[{deployment_id,package,version}]}; slots 0..1000; slots 0 -> empty upgrades.
- R10.2 Second plan for same day -> 409 already_planned (idempotent replays return original).
- R10.3 Rules 3 and 4 enforced: windows; only run packages; strictly newer released; <=1 per (deployment,package); count<=slots; fewer than slots only if no further closing upgrade is available.
- R10.4 Plan doesn't change what deployment runs / exposures until scanner reports.
- R10.5 Plan on a day lower than highest accepted -> 409 stale_time (before already_planned).
- R10.6 Plan day advances highest accepted day.
- R10.7 Upgrade target must be released version newer than current; a plan with a closing alternative should use an upgrade that closes (a non-closing upgrade doesn't count toward "closing"; and tests of maximality: if closing upgrades exist and slots remain, they must be used).
- R10.8 Deterministic order of upgrades? Unspecified (starting policy only) — don't assert order.

## Risk (§11)
- R11.1 weight = criticality × severity × (10 if exploited_day<=d) × (5 if d>fix_by), criticality as of day d.
- R11.2 GET /summary ops only: day=highest accepted, open_exposures, overdue, exploited_open, risk; zeros after reset.
- R11.3 Risk sums open exposures; changes with exploited flag, overdue crossing (d>fix_by strict), criticality change.
- R11.4 Summary "as of highest accepted day".

## Retries (§12)
- R12.1 Idempotency-Key required on the 7 POST endpoints, 1..200 chars (0, 201 -> 422); missing -> 422; invalid chars (non-visible/ non-ASCII?) 422 — ambiguity.
- R12.2 Same key+same body -> identical status+body replay (incl. refusals 409/422? "including when first response was a refusal"), nothing changes; same key different body or different path -> 409 idempotency_key_reuse.
- R12.3 Keys scoped per caller (not token): two callers same key independent; same caller after token change keeps key.
- R12.4 Replay recognised before stale_time (replay with older day than current highest returns original); but after auth/path/body checks (invalid body with reused key -> 422? check order: body then repeated key).
- R12.5 Replay survives restart. Concurrency: parallel same key -> exactly one effect.
- R12.6 Check order for header validity: after body? (idempotency header missing = 422 at "repeated key" step).

## Export/import (§13)
- R13.1 GET /_test/export JSON; POST /_test/import restores everything incl. idempotency responses, highest day, tokens (new/old), plans, exposures; 204.
- R13.2 After import, behaviour identical (stale, replay, already_planned, exposures list, summary).
- R13.3 Foreign/garbage import -> 422, state unchanged.
- R13.4 Import replaces state (not merge).

## Durability & limits (§2)
- R2.1 State survives kill -9 restart; every response sent remains true.
- R2.2 Concurrency up to 50 requests: no lost updates; duplicate releases/advisories/plans exactly one 201.
- R2.3 Capacity: 300 deployments, 3000 releases, 600 advisories, 30 packages/deployment, 20 teams; per-request <1 s.
- R2.4 PORT env var; no outbound network.
