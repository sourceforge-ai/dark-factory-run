# Reviewer notes (stage 3)

## H1 requires on releases dc0a049 (tests 28a2824 by verifier) - ACCEPTED, merged (T1, T2, T10, T13)
- test_requires 62/62, plus domain, ecosystems, closing, closing2, import_stage1, yanks_freezes, exposure, http_plans, planner, versions_eco, http_infra, dashboard all OK one module at a time. test_as_of (H2/H3 tests, 121 failures) is expected red until H2/H3 land; it came in with the verifier's tests commit.
- Own probe (checks/rev/req.py): requires null/dict/string/11 entries/own package/duplicate/extra field/missing keys/bad package name/reversed or same-version bounds in wren and heron/range with a missing key: 422; 10 entries, [], open range, heron range: 201; validation before stale_time; response shows requires as written, [] when absent; duplicate release still 409; replay after restart identical; export identical after restart and after reset+import.
- Changes to older tests only add requires: [] to release shapes and strip it for stage-1 comparisons.
