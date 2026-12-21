# Item C tests (planner, slots/yanks/freezes) - test-writer
File: stage-2/tests/test_planner.py. Contract in its header:
plan(day, slots, deployments, exposures, releases, advisories, yanked=frozenset(), frozen=frozenset())
 -> [{deployment_id, ecosystem, package, version}]; package keys are (ecosystem, name) tuples; yanked = set of
 (ecosystem, package, release_text); frozen = set of deployment ids frozen on `day`.
Status: committed + pushed. Validated against a baseline-based scratch planner: all pass except the 3 tests that need the
"better" strategy (two R26 optimality tests, perf < 1 s). Against stage-1 code: fail fast (TypeError yanked kw / wrong shape).
