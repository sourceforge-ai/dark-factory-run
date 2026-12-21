# Reviewer notes (stage 3)

## H1 requires on releases dc0a049 (tests 28a2824 by verifier) - ACCEPTED, merged (T1, T2, T10, T13)
- test_requires 62/62, plus domain, ecosystems, closing, closing2, import_stage1, yanks_freezes, exposure, http_plans, planner, versions_eco, http_infra, dashboard all OK one module at a time. test_as_of (H2/H3 tests, 121 failures) is expected red until H2/H3 land; it came in with the verifier's tests commit.
- Own probe (checks/rev/req.py): requires null/dict/string/11 entries/own package/duplicate/extra field/missing keys/bad package name/reversed or same-version bounds in wren and heron/range with a missing key: 422; 10 entries, [], open range, heron range: 201; validation before stale_time; response shows requires as written, [] when absent; duplicate release still 409; replay after restart identical; export identical after restart and after reset+import.
- Changes to older tests only add requires: [] to release shapes and strip it for stage-1 comparisons.

## H4 planner aeef945 - REJECTED
- stage-3/app/plans.py is unchanged since the stage move: it still passes releases as bare version texts, so requires never reaches the planner over HTTP (planner.py tolerates bare texts as requires []). Spec example over HTTP (wren libz/api/worker at 1.0.0, api and worker require libz <1.1.0, advisory on libz <1.1.0, released libz 1.1.0 and 2.0.0, api 2.0.0 requires libz>=1.1.0, worker 2.0.0 requires libz 1.1.0..<2.0.0, deployment window every day): slots 2 -> plan [libz 1.1.0] alone, which breaks api's and worker's requirements (rule 3); slots 3 -> same plan, but rule 4 requires api 2.0.0, worker 2.0.0 and libz 1.1.0 (3 slots closes the exposure). Script: checks/rev/h4.py.
- Branch also carries H5 (migrate.py/store.py) and test_via/test_import_stage2 (red until H2/H3).
