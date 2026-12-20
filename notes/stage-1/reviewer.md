# Reviewer notes, stage 1

## W1 (builder: teddy23ai/implementer, tests: shateelion/test-writer)
Status: waiting for the builder's revision. No suite run by me yet.
Tests-first: 4ef2af0, bafafcb and 9f00b09 were all pushed while origin/implementer was still at ec8ad17 (configuration only).

Gaps G1-G4 raised on 4ef2af0 were covered by bafafcb and 9f00b09. T1 (single-space key) and T2 (path 404, D6 kept) fixed in 1299f92.
T4 (ten R27 tests deleted in 1299f92) and T5 (torn journal test) fixed in 353b8ed; diff against 9f00b09 read, 68 tests, only intended changes.
Review W1 against 353b8ed or later, not 1299f92 or cc5cb35.

To probe by hand at review: D4', D6, D7; 50 concurrent mutations under 1 s each; kill -9 during writes.

## W2 (builder: teddy23ai/implementer-2, tests: test-writer abf1f51)
Tests-first: abf1f51 pushed while origin/implementer-2 was still at 2e1d1b0 (configuration only).
Read all 37 tests; no blocking gap. To probe by hand at review:
- two changes to one deployment on the same day (latest wins); caller mutating lists it passed in;
- time for publish_advisory, open_exposures and summary at 300 deployments x 30 packages x 600 advisories (R9, 1 s).

## W3 (builder: oladelebidemiweb/planner, tests: test-writer 5de9b3d)
Tests-first: 5de9b3d pushed while origin/planner held only notes (3fccec4).
- T6 test_R26_never_worse_than_starting_policy...: compares one day's closed weight on shared windows. Planner's W3.md measured its scheduler closing less today in 202 of 500 worlds with weekly windows when fix-by days pass soon, so the test would reject the better design. Fixed in cc5cb35 (fix-by past or 30+ days away; the planner measured 60+).
- Checked and dropped: the metric ignores exposures an upgrade newly opens. A one-day optimal planner that counts them was rejected in 0 of 300 worlds, so this is not a problem in practice.
To probe at review: quarter loss against section 14 on fresh seeds; /plans through HTTP under 1 s at full volume; same output under different PYTHONHASHSEED.

## W4 (builder: teddy23ai/implementer, tests: test-writer 7712078, file unchanged at 353b8ed)
Read all of test_http_domain.py; functional coverage of R16-R25, R31, R32 is good.
- T7 (R9 time limits at full volume) covered in 12b054c, tests/test_http_load.py, 4 tests. Read and agreed, not run. Run it alone, it is timing-sensitive. /plans is timed on its own but is not in the 50 concurrent requests: probe that by hand.
To probe by hand: day rises after a 200 from each mutating endpoint, /tokens included; unknown deployment_id together with a bad limit on GET /exposures (order not stated by the spec).
