# Item C: stage-2 planner (acting planner: planner-backup)
Tests: 29dac68 (stage-2/tests/test_planner.py, 46 tests, all pass). HTTP plan tests (tests/test_http_plans.py, 17) pass with plans.py wired to the planner.

## Method (stage-2/app/planner.py; PLANNER_STRATEGY=baseline|better, default better)
- baseline = stage-2 "starting policy": weight order, oldest usable closing version that fits the slots, passed over otherwise (slot = (package, version) for wren/heron/crane, one per upgrade for plain).
- better: facility-location greedy.
  * pair value = weight closed - weight newly opened, over a 7-day horizon, x10 exploited, x5 overdue step (as W4).
  * slot items: plain = one pair each (its best version, oldest among equal-effect versions); wren/heron/crane = (package, version class representative) serving every eligible deployment. Representative = oldest version in the class that every deployment of the package can reach (so they can share), else the newest.
  * greedy by marginal gain (lazy heap, submodular), pairs move to a better slot when one opens; then spare slots are filled with the remaining closable pairs so rule 4 holds (free joins into already-paid slots first only if slots remain).
  * the baseline's plan is also scored on the same value; the better of the two is returned (guards the greedy against the occasional case where the baseline's order wins).
- Yanked releases are never candidates (per release text; same-version spellings: smallest non-yanked text is named); frozen deployments and deployments outside the day's window never appear.
- Plain version texts that are not MAJOR.MINOR.PATCH ("1.0") are tolerated as dotted numbers (the test file uses them).
- Under load (>60k class x pair evaluations) classes dominated by a newer class with a subset of advisories are dropped (never reduces value, never breaks closability).

## Measured (notes/stage-2/measure_c.py: 90-day quarter, 60 deployments, 12 packages in all four ecosystems, daily releases/advisories/exploit flags/yanks/freezes; loss per spec section 11)
fresh seeds 1000-1019, better vs baseline:
| slots | worse than baseline | mean | worst |
|---|---|---|---|
| 2 | 2/20 | -5.31% | +0.09% |
| 5 | 1/20 | -1.59% | +0.16% |
| 15 | 1/20 | -0.90% | +0.75% |
Seeds 101..707: better on all 21 (-0.1% .. -9.0%).
DEVIATION from mandate step 6: not better on every input (4 of 60 fresh runs, <= 0.75%): the day-by-day greedy cannot see a later advisory landing on the versions it picked. Default stays "better": tests R26 require strictly better on constructed worlds.

## Timing (plan(), 300 deployments x 30 packages, 600 advisories, 1000 slots, ~40k open exposures)
30 pk x 100 releases: 0.14-0.33 s; 1 package x 3000 releases: 0.11-0.13 s; 5 pk x 600 releases: 0.11-0.33 s (all ecosystems).
The test's own perf world: 0.3-0.45 s.

## Wiring
stage-2/app/plans.py builds the planner inputs from state (releases {(eco,name): texts}, yanks via yanks.yanked_keys -> per release text, frozen via freezes.frozen_deployments) and replaces B's rank-translation shim. Merged origin/implementer and origin/implementer-2.
Known, not mine: tests.test_yanks_freezes has 4 failures in POST /yanks (answer shape, unknown_release for same-version spellings); see item D.
