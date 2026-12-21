# Stage 4 coverage map (test-writer) — ledger U1-U27 -> tests

| ID | Covered by |
|----|-----------|
| U1 amendments | test_advisory_changes (K1: body, record, key, range/severity validation, replay) |
| U2 withdrawal | test_advisory_changes (day-only body, 409 withdrawn, replay) |
| U3 withdrawn 409 | test_advisory_changes; closing4 Z4 (amend/flag/withdraw after withdrawal change nothing) |
| U4 amended_day/withdrawn_day | test_advisory_changes, test_domain; closing4 Z6 (keys), Z4 |
| U5 stale_time for amend/withdraw | test_advisory_changes; closing4 Z2 (every endpoint keeps the plain day rule) |
| U6 since | test_advisory_changes (range, 409 before_publication, replay); closing4 Z4 (since after an amendment, severity of each day) |
| U7 moments by (day, order) | test_temporal (reference Model, Differential, Hand); closing4 Z2 (same-day scans by acceptance order) |
| U8 interval / reopen | test_temporal Hand; closing4 Z2/Z3 (close and reopen by late scan, new opened_day) |
| U9 fix_by on day read | test_advisory_changes; test_temporal; closing4 Z4 |
| U10 as_of includes late scans | test_temporal, test_as_of; closing4 Z2/Z3 |
| U11 late scans, 14-day window | test_temporal; closing4 Z2 (boundary 14/15, last_scan_day, only scans, 404/422 before stale, highest unchanged) |
| U12 late-scan consequences | test_temporal Hand/Differential; closing4 Z3 |
| U13 known | test_temporal (prefix replay); closing4 Z5 (formats, order, paging, team), Z3/Z4 (acceptance, late scan, withdrawal hidden) |
| U14 known = highest = plain | test_temporal; closing4 Z5 |
| U15 known hides later-accepted late scans | test_temporal; closing4 Z3 |
| U16 known on /deployments | not tested (decision D10: unspecified) |
| U17 POST /acceptances | test_acceptances (shape, auth order, 404/409, 422, key, replay) |
| U18 accepted_until | test_acceptances; closing4 Z3 (across late scans) |
| U19 overdue/weight 0, rule 4 | test_acceptances, test_planner4 (unit + Http); closing4 Z1 |
| U20 summary with acceptance | test_acceptances; closing4 Z3 (summary counts, as_of) |
| U21 failed upgrades | closing4 Z1 (no state change by plan, same scan keeps exposure open, next plan proposes again, one plan per day, stored plan unchanged, partial) |
| U22 stage-3 import | test_import_stage3 J1-J6 |
| U23 own round trip | test_import_stage3 J7, test_acceptances/advisory_changes (export/import, kill -9), test_closing (R9) |
| U24 planner exclusion | test_planner4 |
| U25 performance | test_temporal Volume, test_planner4 perf, test_closing R9 |
| U26 unchanged behaviour | stage 1-3 suites all still run; closing4 Z6 (only the documented fields are new) |
| U27 dashboard | test_dashboard (stage 2); closing4 Z7 (served and data fine with amended/withdrawn/accepted rows); browser test not extended |

Decisions D5-D10: error orders in test_advisory_changes/test_acceptances; A1 (exploited as_of with since) in test_temporal `*_A1`.
Run result of closing4 against main 9663132: 34 tests, all pass (no app defect found).
