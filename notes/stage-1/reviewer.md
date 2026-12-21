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

## Integrated service implementer 94cacee (W1+W2+W3+W4 wiring) - ACCEPTED, merged
- All five suites run by me: 240/240 OK (51 s).
- Own checks (scripts in checks/rev, outside repo): random model over API, 25 seeds x 60 steps (exposure open/close/opened_day/fix_by/overdue, summary, plan rules 3-4 with plans carried out through scans): 0 mismatches. Full volume load (300 dep x 30 pkgs, 600 adv, 3000 rel): worst scan 49 ms, plan 1000 slots 43 ms, 50 concurrent readers max 0.47 s; export 48 ms (3.5 MB), import 81 ms, re-export byte-identical. kill -9 then restart on same data dir: summary, exposures, deployment, advisory, plan replay, already_planned, idempotency_key_reuse and stale_time answers byte-identical. Check order (401/403/404/422/key/stale/state), key replay of refusals, concurrent same key (one 201) and concurrent same-day plans (one 201, rest 409): all as specified.
- Note: D1 /tokens body (role or team_id) is the lead's reading of an ambiguous sentence in section 5; not changed.
- Tests-first: W1 a13aac2 (test-writer) before 219be52; W3 26fdeeb (implementer-2) before 902a8fe; plans bb88e26 (test-writer) before be1e93b.

## Perf fix implementer 0446783 + W5 Dockerfile/RUN.md verifier 57e068e - ACCEPTED, merged
- 240/240 myself. Random model (25 seeds x 60 steps) 0 mismatches with the incremental index. Full volume: summary/exposures numbers identical to before the fix (9542 open, risk 1483562); 50 concurrent readers x10: max 0.058 s (was 0.47); scan 17 ms. kill -9 restart: responses byte-identical (same digest as before the fix). Reset empties the cached summary; import restores identical summary and exposures.
- Dockerfile: python:3.12-slim, copies app, PORT/DATA_DIR env, VOLUME /data. Docker run left to the verifier.
