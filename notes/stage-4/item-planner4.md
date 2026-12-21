# Item K5 — planner with accepted exposures (test-writer)
File: stage-4/tests/test_planner4.py. Contract: plan(..., accepted=frozenset()) of (deployment_id, advisory_id); `exposures` still lists accepted ones, planner filters.
Classes: Hand (13, K5_*), Randomised (4: rules, never-worse-than-baseline on visible exposures, all-accepted => [], perf 300dep/600adv <1s), Http (10, via POST /acceptances).
Validation: scratch copy with wrapper filtering accepted then calling stage-3 planner: Hand+Randomised pass. Http untested against a real service (needs K4); the stub fails: TypeError (accepted kwarg) / 404.
Ambiguity noted: Http tests assume acceptance `day` may exceed highest day and plan days are free to be chosen in any order afterwards.
