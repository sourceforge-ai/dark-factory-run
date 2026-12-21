# Reviewer notes, stage 4

## K4+K5 (planner 845f04a + verifier 47ba257 + c6d3fa6) - ACCEPTED
All modules run one at a time. Green: planner4 27, planner 62, http_plans 17, http_plans3 6, requires, as_of, import_stage1/2, closing/2/3, ecosystems, exposure, yanks_freezes, versions_eco, http_infra, dashboard.
Expected reds: acceptances 1 (withdrawal route, K1), domain 4 (advisory shape, K1), advisory_changes 133F+5E (K1), temporal 53F+2E (K2/K3).
One red NOT in the list: test_via.test_T3_every_exposure_has_via asserts the old exposure key set without `accepted_until` (spec requires the key). Test-side fix needed.
Own probe (checks/rev/acc.py): accepted_until/overdue for overlapping acceptances on 68 as_of days = 0 mismatches; 404 before 409; refusal replay identical; key reuse 409; until<day 422; team other's deployment 404; restart and export/import round trip identical across summary and exposures at all days.
