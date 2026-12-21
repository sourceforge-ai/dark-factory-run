# Reviewer notes, stage 4

## K4+K5 (planner 845f04a + verifier 47ba257 + c6d3fa6) - ACCEPTED
All modules run one at a time. Green: planner4 27, planner 62, http_plans 17, http_plans3 6, requires, as_of, import_stage1/2, closing/2/3, ecosystems, exposure, yanks_freezes, versions_eco, http_infra, dashboard.
Expected reds: acceptances 1 (withdrawal route, K1), domain 4 (advisory shape, K1), advisory_changes 133F+5E (K1), temporal 53F+2E (K2/K3).
One red NOT in the list: test_via.test_T3_every_exposure_has_via asserts the old exposure key set without `accepted_until` (spec requires the key). Test-side fix needed.
Own probe (checks/rev/acc.py): accepted_until/overdue for overlapping acceptances on 68 as_of days = 0 mismatches; 404 before 409; refusal replay identical; key reuse 409; until<day 422; team other's deployment 404; restart and export/import round trip identical across summary and exposures at all days.

## K1+K2+K3+K6 (implementer 04c136e + implementer-2 4e2ea95 + test-writer 397d640) - ACCEPTED
All 23 stage-4 modules green one at a time on the merged tree (temporal 31, advisory_changes 80, acceptances 79, import_stage3 33, ...). Old-copy edits (test_domain 2, test_ecosystems 1, test_http_infra 2) only drop/flip the stale_time asserts for scans within 14 days; justified by "A scan's day may be up to 14 lower".
Own probes (checks/rev/tmp4.py, tmp4b.py, imp4s.py): late scan 14 ok / 15 stale_time; late scan opens exposure in the past (opened_day, fix_by from it, overdue now); split by later scan and removal by late scan; severity amendment moves fix_by by the day read (as_of 20: 13, as_of 21: 186); withdrawal ends exposure and 409 withdrawn for amend/withdraw/flag; since validation (422 / 409 before_publication); known = highest equals plain as_of for all days; known cutoff by acceptance order incl. same-day; known errors 422 (after as_of); kill -9, export/import identical for as_of and known; tamper 422; real stage-3 export imports (plan replay identical, scan before highest day = 409, known >= highest day).

## F-K cold known summaries (implementer 00b2561) - ACCEPTED
All 24 stage-4 modules green one at a time (a burst of reds in closing/closing3/domain/ecosystems/exposure right after the 130 s temporal run was port exhaustion; each green on rerun). Own check (checks/rev/fk.py, seeds 1-4): random late scans, amendments, since flags, withdrawals, acceptances; 48 (as_of, known) pairs per seed, summary equals the aggregate of GET /exposures (paged) with weights recomputed by me: 0 mismatches live, after kill -9 restart and after export/import; outputs identical across all three; known=highest equals plain as_of; 18-36 pairs per seed where known differs from plain.
