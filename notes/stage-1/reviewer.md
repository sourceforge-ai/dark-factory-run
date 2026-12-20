# Reviewer notes, stage 1

## W1 (builder: shateelion/verifier since the lead's reassignment, was teddy23ai/implementer, tests: shateelion/test-writer)
Status: waiting for the builder's revision. No suite run by me yet.
Tests-first: 4ef2af0, bafafcb and 9f00b09 were all pushed while origin/implementer was still at ec8ad17 (configuration only).

Gaps G1-G4 raised on 4ef2af0 were covered by bafafcb and 9f00b09. T1 (single-space key) and T2 (path 404, D6 kept) fixed in 1299f92.
T4 (ten R27 tests deleted in 1299f92) and T5 (torn journal test) fixed in 353b8ed; diff against 9f00b09 read, 68 tests, only intended changes.
Review W1 against 353b8ed or later, not 1299f92 or cc5cb35.

To probe by hand at review: D4', D6, D7; 50 concurrent mutations under 1 s each; kill -9 during writes.

## W2 (builder: oladelebidemiweb/planner since the lead's reassignment, was teddy23ai/implementer-2, tests: test-writer abf1f51)
Tests-first: abf1f51 pushed while origin/implementer-2 was still at 2e1d1b0 (configuration only).
Read all 37 tests; no blocking gap. To probe by hand at review:
- two changes to one deployment on the same day (latest wins); caller mutating lists it passed in;
- time for publish_advisory, open_exposures and summary at 300 deployments x 30 packages x 600 advisories (R9, 1 s).

## W3: ACCEPTED and merged (builder: oladelebidemiweb/planner daa46ad, tests: test-writer cc5cb35 + dbdd679)
Tests-first: 5de9b3d and cc5cb35 by test-writer, before the builder's first code commit 0769e05. Builder edited no tests.
- Suite: 20 of 20 at dbdd679, again on main.
- Own checker from spec.md: 3,000 random worlds, 0 rule breaks, inputs unchanged, same digest under two hash seeds; PLAN_STRATEGY=starting equals my own section 14 policy in all of them.
- Time, function alone, 300 deployments x 30 packages x 600 advisories, 47,000 exposures: median 281-362 ms, worst 542 ms.
- Own simulator, 8 pairs of 90-day quarters (2-8 or 30-60 slots; weekly, daily, mixed windows): loss 17.2% to 44.1% below section 14, never above. The planner's 52-64% comes from its own simulator; not reproduced here.
Carry to W4: /plans over HTTP must stay under 1 s with the worst 542 ms inside the global lock, also among 50 concurrent requests.
Main after the merge: W1, W2 and W4 tests fail because app/server.py, versions.py and exposure.py are still stubs.

## W4 (builder: teddy23ai/implementer, tests: test-writer 7712078, file unchanged at 353b8ed)
Read all of test_http_domain.py; functional coverage of R16-R25, R31, R32 is good.
- T7 (R9 time limits at full volume) covered in 12b054c, tests/test_http_load.py, 4 tests. Read and agreed, not run. Run it alone, it is timing-sensitive. /plans is timed on its own but is not in the 50 concurrent requests: probe that by hand.
To probe by hand: day rises after a 200 from each mutating endpoint, /tokens included; unknown deployment_id together with a bad limit on GET /exposures (order not stated by the spec).
