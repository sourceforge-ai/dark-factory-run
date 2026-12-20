# Reviewer notes, stage 1

## W1 + W4: ACCEPTED at a8f7d0c and merged, main 72eaa70 (builders: verifier W1, planner W4; tests: test-writer 5630428)
210 of 210 on main: infra 71, domain 77, planner 20, versions 11, exposure 26, load 5. Builders edited no tests.
Tests-first: W1 tests 353b8ed and W4 tests 7712078 precede the first code commits. The four rejection tests (5630428, 21:03:15) came 2 s after the verifier's fix commit (5b0442d, 21:03:13), written independently by another seat.
- All four rejection items fixed (R28 checksum, R11, R9 recorded plans, R14), Content-Length 422, export encoded under the lock.
- Own model of the whole API through Service.handle: 31,500 random requests, 1,211 restarts, 967 export/import round trips with reordered keys, every error code hit, 0 mismatches.
- kill -9 x6 during mixed writes: 3,157 answers, 55 of them plans, none lost or changed, same export after a second restart.
- R9 under 50 at once at 26,098 open exposures: NOT settled. CPU: plan 191 ms, summary 16 ms; 1 plan + 17 scans + 16 summaries + 16 pages sum to 459 ms. Wall clock on this host (2 physical cores, 56% busy): slowest 0.65 to 1.57 s on all cores, 0.93 to 2.10 s on two. Must be timed in Docker with 2 CPUs (no daemon here).
- Docs to clean: ARCHITECTURE.md has the old W1 section twice (the second mention of `domain`), and Export lacks the checksum.

## W1: first review, REJECTED at 63add79 (builder: shateelion/verifier, tests: test-writer 353b8ed)
Tests-first holds: tests 353b8ed before the first code commit 63add79; builder edited no tests.
Ran with my own throwaway domain routes (W2 engine, W3 planner): 67 of 68 pass; the 1 failure is a wrong test (below).
To fix before acceptance:
- R28: /_test/import accepts altered exports (204), e.g. a deployment without team_id, criticality "x", release version "junk", another highest_day. After the first, GET /deployments/d1 gives 500. §13: 422 and no change.
- R11: body with 5,000 nested arrays gives 500 on /releases and /_test/reset (RecursionError). Needs 422.
- R9: restart recomputes every plan. 26,098 open exposures, 40 daily plans: start 14.3 s against 1.1 s without, 330 ms a plan, so about 60 s for 180 days (limit 60 s). Keep the response in the journal record so replay need not plan again.
- R14/R20: ids in the path are not percent-decoded: /deployments/a:b 200, /deployments/a%3Ab 404.
Not blocking: Content-Length "abc" gives 413, not 422; export is serialised after the lock is released (12 s of trying did not produce a bad export).
Good: kill -9 during 20 writers, 6 times, 1,906 answered requests, none lost or changed; keep-alive GET median 0.4 ms.
Test to fix (test-writer): test_R9_kill9_keeps_every_response_true repeats a day 2 release after day 4 and expects already_released; §4 puts stale_time first. With day 4 it passes.
Tests added for all four items in 5630428, kill9 day fixed in 5f53011. Read and agreed.
D8: R9 is solved with the planner's `recorded=True` route (c8710b4). Measured: 40 plans + 1,600 scans at 26,098 open exposures restart in 1.4 s, state identical.
W1 and W4 now come as ONE revision on branch planner, based on verifier. Review that, not the parts.

### Early look at W1+W4 (c8710b4 + tests 5630428 + throwaway fixes of mine for R11, R14, R28), not a verdict
Infra 71 and domain 77 tests all pass, so the new tests can be met. 50 at once: with 1 plan slowest 0.46 s, with 5 plans 0.76 s, none over 1 s (this machine, no Docker, 26,000 open exposures).
Still to do at review: same under 2 CPUs in Docker if available, routes.py line by line against §5 to §11, export taken under the lock.

## W2: ACCEPTED and merged (builder: oladelebidemiweb/planner 3d2a70b, tests: test-writer abf1f51), main 4c7b157
Tests-first holds (code starts at 2bdc014); builder edited no tests. 37 of 37, again on main; W3 20 of 20.
- Own brute-force model of §3, §8, §9, §11: 42,000 random steps with JSON round trips, 841 reopened exposures, no difference in exposures, paging, summary or planner views.
- planner.py now shares W2's functions: same output as daa46ad on 8,400 states.
- Time with 48,336 open exposures: summary 36 ms, all rows 72 ms, late page 1 ms; plan median 495 ms, worst 620 ms (daa46ad: 421 and 529).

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
