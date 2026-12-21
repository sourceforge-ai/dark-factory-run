# Stage 2 ledger (exposure) - acting Lead: shateelion/lead-backup
Spec: C:\dev\dark-factory\challenges\exposure\spec\stage-2.md (stage-1 rules continue). Folder stage-2/ = copy of stage-1 at main 2ee0cd2; stage-1/ is frozen. Stage 2 must also pass stage-1's tests (stage-2/tests keeps all 284).

## Requirements
S1  Ecosystems plain|wren|heron|crane; package identity = (ecosystem, name). `ecosystem` optional on release, advisory, each scan package, yank; default plain; other value 422 (also non-string).
S2  Every record naming a package carries `ecosystem` beside it: release, advisory, deployment packages entries, exposure, plan upgrades, yank.
S3  Deployment `packages` ordered by ecosystem name then package name (string compare).
S4  GET /exposures optional `ecosystem` filter (422 on other value; plain default does NOT apply: absent = all).
S5  Version text per ecosystem; text not a version of that ecosystem, or >64 chars, 422. Range bounds are in the advisory's ecosystem; both-version ranges still need introduced < fixed (in that ecosystem's order).
S6  "Same version" = neither older: equal under ecosystem order though written differently (e.g. heron 2.0 == 2.0.0, wren build metadata ignored, crane revision 0 == absent, leading zeros in digit runs). Every version comparison, "released version" lookups, duplicate release (409 already_released), unknown_release, yank lookup, duplicate package in a scan (422?) use this equivalence.
S7  Records keep the version text as written: release as released, ranges as published, deployment packages and exposure `version` as the latest scan wrote, upgrade as the plan wrote it (the release as released).
S8  plain: MAJOR.MINOR.PATCH numbers (<=9 digits, no leading zero) as stage 1.
S9  wren: numbers MAJOR.MINOR.PATCH, optional -prerelease, optional +build; identifiers [0-9A-Za-z-]+ dot separated, numeric-only identifier must be a number (no leading zero, <=9 digits); order: core, no-prerelease newer, identifiers left to right (numeric as numbers, alnum as strings, numeric < alnum... numeric is NEWER than alphanumeric per spec: "a numeric identifier is newer than an alphanumeric one"), shorter prefix older, build ignored. Empty identifiers invalid.
S10 heron: [epoch!]release[suffix]; epoch number, release 1..5 numbers dot separated, suffix one of aN bN rcN .postN .devN (N number); order: epoch, release (shorter padded with zeros), suffix .dev < a < b < rc < none < .post, same kind by number.
S11 crane: [epoch:]upstream[-revision]; epoch number; upstream starts with digit, chars [0-9A-Za-z.+~]; revision same charset (not necessarily digit start); digit runs <=9 digits, leading zeros allowed; no revision = "0"; split at the LAST... (spec: "-" then revision) -> upstream/revision split at the last hyphen? Decision D1. Compare epoch, upstream, revision with the alternating non-digit/digit run algorithm: '~' < end-of-run < letters < '.' < '+'; letters by string; digit runs as numbers, empty = 0.
S12 Plans count slots: all upgrades of one wren/heron/crane package (ecosystem+name) to the same version (same-version equivalence) take one slot across deployments; each plain upgrade takes its own slot. Rule 3: slots used <= slots, <=1 upgrade per (deployment, package). Rule 4: fewer than slots slots only when no further allowed upgrade would close an open exposure.
S13 POST /yanks (feed, idempotent, day-carrying): {ecosystem?, package, version, day}; 200 {"yank":{ecosystem,package,version as released,day}}; unreleased 409 unknown_release; already yanked 409 already_yanked (checked by same-version); unknown/invalid fields 422; stale_time; from yank on no plan upgrades to the yanked release; a scan may still report it.
S14 POST /freezes (team own deployments, ops; idempotent; day-carrying): {deployment_id, from, until, day}; from>=day, until>=from; 201 {"freeze":{deployment_id,from,until,day}}; unknown deployment or other team's -> 404; deployment frozen every day from..until of each freeze; plans on a frozen day have no upgrade of that deployment.
S15 Import of a stage-1 export: POST /_test/import accepts a document exported by the stage-1 service; all packages plain; quarter continues; responses completed before the export repeat exactly (idempotency records incl. their original bodies without ecosystem field as they were). Fixture: generate real stage-1 exports from frozen stage-1/ code at main 2ee0cd2.
S16 GET /dashboard: no token, served by the service itself, loads nothing from other hosts. data-testid: dashboard-token (input), dashboard-open, dashboard-refresh (buttons), dashboard-error (visible with a message only when the token is not the ops token; nothing of the fleet shown; absent/hidden otherwise), summary-day, summary-open-exposures, summary-overdue, summary-exploited-open, summary-risk (plain decimal integers), exposures-ecosystem (select, 5 options values "", plain, wren, heron, crane; choosing one shows matching exposures), exposures (container; children = first 50 exposure rows of GET /exposures in the chosen ecosystem, in order), per row `exposure-{dep}/{adv}`, `...-package` ("heron libz"), `...-version`, `...-due` (fix_by integer), `...-state` (exploited, else overdue, else open). Before dashboard-open succeeds no summary-* or exposure-* element is visible. Refresh keeps token and ecosystem filter.
S17 §14 starting policy in plans: every package in its ecosystem, versions in that ecosystem's order, slots counted as in S12, no frozen deployment on the plan day, no yanked release; the version = the oldest that closes the exposure AND leaves the plan's slot use <= slots; exposure no such version closes is passed over and the walk continues; upgrade names the release as released.
S18 Quality (R36 carries): quarter loss lower than the baseline with slot sharing (planner should batch deployments onto shared package-version slots).
S19 Stage-1 behaviours unchanged for plain packages (responses for plain now also carry ecosystem "plain"; stage-1 tests are updated by test authors only where the response shape grew).
D1 crane revision: the revision is the part after the LAST '-' (a hyphen may appear only as that separator, upstream cannot contain '-' since not in its charset), so at most one '-' is valid. 
D2 Response shape: add "ecosystem" key to every record in all responses (including plain). 
D3 stage-1 tests inside stage-2/tests that assert exact shapes (deployment packages entries etc.) get updated by their test authors with a note; behaviour tests stay.
D4 Export format of stage 2 may change; it must still import stage-2's own exports and stage-1's.
D5 Seats: acting backups as in stage 1; originals out.

## Work items
| ID | Req | Builder | Test author | Files | depends | Status |
|---|---|---|---|---|---|---|
| A  | S5-S11 (versions.py: 4 ecosystems, key function, same-version) | implementer-2-backup | test-writer | stage-2/app/versions.py | - | tests pending |
| B  | S1-S4, S6, S7, S19 (ecosystem plumbing in catalog, exposures, domain) | implementer-backup | verifier | stage-2/app/catalog.py, exposures.py, domain.py | A | tests pending |
| C  | S12, S17, S18 (slot sharing planner, freezes/yanks respected) | planner-backup | test-writer | stage-2/app/planner.py, plans.py | A | tests pending |
| D  | S13, S14 (yanks, freezes routes) | implementer-2-backup | verifier | stage-2/app/yanks.py, freezes.py, domain.py route lines | A,B | tests pending |
| E  | S15 (stage-1 import) | implementer-backup | test-writer | stage-2/app/store.py | B | tests pending |
| F  | S16 (dashboard) | implementer-2-backup | implementer-backup | stage-2/app/dashboard.py | B | tests pending |
| G  | Dockerfile/RUN.md for stage-2, full checks, harness stage 2 | verifier | - | stage-2/Dockerfile, RUN.md | all | |

## Additions from test-writer's independent list (accepted)
S20 Duplicate package in a scan judged on (ecosystem, name); heron libz + crane libz legal; same-version spellings of one package (heron 2.0 + 2.0.0) = duplicate 422.
S21 Range introduced<fixed uses ecosystem order; equal (heron 1.0 vs 1.0.0) -> 422.
S22 64-char cap on every version text incl. plain; non-string version 422.
S23 New release "same version" as existing in that ecosystem -> 409 already_released (heron 2.0 then 2.0.0; crane 1.2 then 1.2-0; wren 1.0.0+a then 1.0.0+b).
S24 wren build identifiers may have leading zeros (+001 ok); only pre-release numeric identifiers must be numbers (-01 invalid).
S25 GET /exposures?ecosystem= accepts exactly plain|wren|heron|crane; empty/unknown 422.
S26 Yank/release lookup, unknown_release, duplicate scan packages use the same-version rule; yanking heron 2.0.0 also yanks 2.0; answer names release as released.
S27 409 checks run after stale_time; idempotency keys per caller, including team callers on POST /freezes.
S28 Freeze days inclusive; multiple freezes stack; frozen deployment can still be scanned, exposures stay open.
S29 Completed stage-1 responses replay byte-for-byte without ecosystem after import.
S30 Tampered stage-1 export -> 422, no change; stage-2's own export round-trips.
S31 Dashboard hides all summary-*/exposure-* before first successful open; wrong token shows dashboard-error and none of the fleet.
