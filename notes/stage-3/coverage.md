# Stage 3 coverage T1-T20 (test-writer, main c76f63c)
| ID | Tests |
|---|---|
| T1 requires validation/record | test_requires T1_* (62); test_closing3 C1 |
| T2 requirement holds / running release | test_via (running release decides, same-version lookup); test_planner Requirements |
| T3 via | test_via (26); test_closing3 C1_via, C3 |
| T4 rule 3 consistency | test_planner (unit), test_http_plans3, test_closing3 C1/C2 (HTTP end to end, ecosystem order) |
| T5 section 14 baseline with sets | test_planner (baseline vs planner, random worlds) |
| T6 as_of parsing/bound | test_as_of T6_*; test_closing3 C4 (D4 formats, repeated param) |
| T7 as_of exposures | test_as_of T7_*; test_closing3 C3 (via as it was, filters, teams) |
| T8 as_of summary | test_as_of T8_*; closing3 C3 summary |
| T9 as_of deployment | test_as_of T9_*; closing3 C4 no-scan |
| T10 no as_of unchanged | stage-2 suites updated + test_import_stage2 I1 |
| T11 stage-2 import | test_import_stage2 I1-I6 |
| T12 yank/freeze with sets | test_planner T12_*; closing3 C1 frozen, C2 yanked companion |
| T13 stage-1 import | test_import_stage1; closing3 C5 |
| T14 performance | test_planner perf (<1 s volume); load tests: not mine (verifier) |
| T15-T17 | test_planner Requirements + random rule 3/4 checks |
| T18 | test_via cycles/ecosystems |
| T19 | test_as_of T6, closing3 C4 |
| T20 | test_import_stage2 I4 |
test_closing3: 24 tests, all pass on main c76f63c in a scratch copy; test_via 26, test_planner 62, test_import_stage2 21 also pass on main. No defect found.
