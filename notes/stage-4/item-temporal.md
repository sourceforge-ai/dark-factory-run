# K2/K3 temporal tests: stage-4/tests/test_temporal.py
Classes: Stage3Subset (model vs service on scripts the stage-3 service handles: PASSES on the stage-3 copy, validates the model),
Differential (4 seeds, full scripts: late scans, amendments, withdrawals, flags with since, changes; compares statuses, /exposures,
/summary, /deployments/{id}, live, as_of, known), Hand (25 explicit cases), Volume (300 deployments x 30 packages, 600 advisories, 180 days,
late scans + amendments, 50 concurrent as_of/known reads < 1 s; setup ~40 s).
Assumption A1 (constant FLAG_ANYTIME in the file, tests named *_A1): a flag with `since` restates the past: exploited(as_of) = exploited_day <= as_of
even when the flag request's own day is greater than as_of; with known the flag counts only when accepted inside the prefix.
Against the stage-4 copy (= stage 3): Hand 20 fail + 2 error as expected (features missing), Stage3Subset passes.

## Fix after reviewer bfd1584
test_via T3 key set now includes accepted_until (stage 4 requires it). EX_KEYS in test_temporal is a projection, unaffected; no other own exposure-key-set asserts (grep checked).
