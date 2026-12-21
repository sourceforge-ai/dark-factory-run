# Stage 3 ledger (exposure) - acting Lead: shateelion/lead-backup
Spec: C:\dev\dark-factory\challenges\exposure\spec\stage-3.md (stage 1+2 continue). Folder stage-3/ = copy of stage-2; stages 1 and 2 are frozen.

## Requirements
T1  Release may carry `requires`: list of up to 10 requirements {package, range} ; package is in the SAME ecosystem, differs from the release's own package, at most once per release; package need not have a release; range as §3/"Versions" in the ecosystem order (introduced<fixed strict etc); extra fields 422; >10 -> 422; `requires` not a list -> 422. Release record ALWAYS shows `requires` ([] when none), kept as written (versions as written).
T2  A package requires another on a deployment when the release of the version the deployment runs lists it (same-version lookup of the release as released). The requirement holds when the deployment runs the required package at a version inside the range. Version of a package run but not released? (scans need released versions so always found.)
T3  Top-level: a package a deployment runs is top-level when no other package the deployment runs requires it (requirement listed by the running release, whether or not it holds). Every exposure gains `via`: top-level packages from which the exposure's package can be reached following requirements between packages the deployment runs (also the package itself when top-level); names are package names, sorted in package order (string compare), no repeats; [] when no top-level reaches it (e.g. cycles). Reachability follows requirements between RUN packages irrespective of whether the range holds? (D1: follow the listed requirement edges to packages the deployment runs, ignoring whether the range holds.) via recomputed when scans, releases? (releases don't change what runs) change.
T4  Plans rule 3 (third sentence): after a deployment's upgrades in a plan are carried out together (all at once), every requirement of an upgraded package holds, and so does every requirement ON an upgraded package (i.e. every package running that requires an upgraded package must still have its requirement satisfied; the requirements of the NEW release versions of upgraded packages must hold, against the post-upgrade state). Rule 4 replaced: a plan takes fewer than slots slots only when no set of upgrades of ONE deployment, which rule 3 allows to be added to the plan together, would close an open exposure. Slot accounting as stage 2.
T5  §14 policy: add an upgrade only when rule 3 allows adding it to the plan; version = oldest that closes the exposure and rule 3 allows; passed over otherwise; after an add, walk the list again; when a walk adds nothing, take the first exposure on the list that a SET of upgrades of its deployment (rule-3 consistent together with the plan) would close, add the set with the fewest upgrades, walk again; stop when none. (Planner must still beat this baseline; R36/S18.)
T6  as_of query param on GET /exposures, GET /summary, GET /deployments/{id}: integer 0..highest accepted day; anything else 422 (checked after limit and after for /exposures). With as_of, show the fleet at the end of that day after every request with day <= as_of and nothing later.
T7  as_of exposures: those open at end of that day with the `version` and `via` they had then; exploited = exploited_day <= as_of; overdue = as_of > fix_by; other query params apply (ecosystem, deployment_id, limit, after). as_of for a team caller: own deployments only; 404 rules unchanged.
T8  as_of summary: day = as_of; counts and risk from those exposures with weights on that day (criticality as of that day, x10 if exploited_day <= as_of, x5 if as_of > fix_by).
T9  as_of deployment: criticality and windows as of the end of that day; packages = what its latest scan up to that day reported; last_scan_day = that scan's day (null when none).
T10 Without as_of nothing changes (stage-2 responses plus `requires` on releases and `via` on exposures).
T11 Import of a stage-2 export: its releases require nothing ([]), every package keeps its ecosystem, quarter continues, completed responses replay exactly as before (bodies recorded before the export have no requires/via fields). After such an import, as_of must be >= the highest day the document records; earlier -> 422. (D2: history before the import is unknown; as_of >= imported day is answered from the imported state, as of that day.)
T12 Yank/freeze interplay with requirements: yanked releases never chosen; frozen deployments no upgrades; sets of upgrades must respect them.
T13 Stage-1 and stage-2 import still work (stage-1 export imports too).
T14 Performance: 50 concurrent at full volume < 1 s incl. as_of reads and plans with sets (CPU risk); history must not blow memory (3 GiB) at 180 days x 300 deployments x 30 packages.
D1 via follows requirement edges listed by the running release between run packages, irrespective of range holding.
D2 as_of for an imported stage-2 document: state at the import is the history base.
D3 History kept as per-day change records (event-sourced), journal/export carry it so restart and export/import keep as_of answers identical.

## Work items
| ID | Req | Builder | Test author | Files | depends |
|---|---|---|---|---|---|
| H1 requires on releases (T1,T2) | implementer-2-backup | verifier | catalog.py releases, domain.py | - |
| H2 via + exposures as_of + summary as_of (T3,T6-T8,T10) | implementer-backup | test-writer (via), verifier (as_of) | exposures.py | H1 |
| H3 deployment as_of + history store (T9, D3) | implementer-2-backup | verifier | store.py, catalog.py | H1 |
| H4 plans with requirements and sets (T4,T5,T12) | planner-backup | test-writer | planner.py, plans.py | H1 |
| H5 stage-2 import (T11,T13) | implementer-2-backup | test-writer | migrate.py, store.py | H1,H3 |
| H6 Dockerfile/RUN.md, full checks, harness stage 3 | verifier | - | stage-3/ | all |

## Additions from test-writer's list (accepted)
T15 Plan upgrades need not close an exposure themselves (e.g. api/worker moves in the spec example): rule 3 only requires consistency; drop the stage-2 "every upgrade closes one" check in stage 3.
T16 Rule 3 judged on the NEW release's `requires` against the post-upgrade state of the whole deployment; a requirement on a package the deployment does not run does not hold (release not allowed); already-failing requirements between non-upgraded packages are not our business; a non-upgraded package that requires an upgraded one must still have its requirement hold afterwards.
T17 Rule 4's set = upgrades of ONE deployment on top of its upgrades already in the plan (no second upgrade of the same package), slot count of plan+set <= slots; "close" = closes an exposure the plan so far had not closed.
T18 via per ecosystem (wren libz and crane libz are different nodes); a requirement naming a package that is not run adds nothing; a cycle with no top-level entry gives via []; a->b->a: neither top-level.
T19 as_of parsing: same integer rule as `limit` (digits only decision D4: "01" and "+1" and " 1" rejected, only canonical decimal 0..highest accepted), bool/float/empty/repeated parameter 422; checked after limit and after; deployment as_of with no scan up to that day: packages [] and last_scan_day null.
T20 After a stage-2 import, as_of below the imported highest day is 422 on all three endpoints, also after later requests.
