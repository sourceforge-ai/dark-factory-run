# Reviewer notes (run 3, stage 1)

## W4 planner cb0b124 - ACCEPTED, merged
- tests.test_planner 20/20 myself. Own random-world check (400 worlds, both strategies): rules 3 and 4 exact (min(slots, closable pairs)), window/package/release/newer/one-per-pair, deterministic, inputs not mutated. 0 violations.
- Fallback experiment (compute both, return lower immediate residual weight): worse-than-baseline counts unchanged (slots 3: 0/15, 8: 1/15, 30: 0/15) and total loss slightly higher at slots 3 (812.8M vs 811.4M). Not required.
- Tests-first: tests 785b0ca (test-writer) precede planner-backup commits.
- Open: POST /plans route (one per day, 409 already_planned) not wired yet.

## W2 domain eb8f240 - ACCEPTED, merged (brought the W1 skeleton 219be52 with it; W1 itself still to be reviewed: test_http_infra 13 failures + 11 errors on skeleton)
- tests.test_domain: eb8f240 alone 61/77 (16 need /exposures W3 and /plans). With ae5450a (W3 merged) + planner: 76/77; remaining one (R21 plans) needs POST /plans.
- Live probe: versions (leading zero, 10 digits, unicode digits, trailing space), ranges (equal bounds, missing key), duplicate release 409, scan duplicate 422, unknown_release atomic, stale_time, changes validation, exploited 409/404 all as specified.
- Tests-first: test_domain cfec57d by verifier before implementer-2 commits.
