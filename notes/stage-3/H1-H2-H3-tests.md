# Stage 3 tests by verifier (H1, H2/H3)
- stage-3/tests/test_requires.py (62 tests): `requires` on releases (T1/T2): shape, as written, <=10, own/repeat refused, range validity per ecosystem (strict introduced<fixed, same-version bounds), name grammar, 409 duplicates, idempotency, stale/validation order, restart + export/import.
- stage-3/tests/test_as_of.py (63 tests): as_of validation (T6), exposures (T7), summary (T8), deployment (T9), a ten-day timeline whose live end-of-day snapshots must equal later as_of reads, restart (kill -9) and export/import.
Against the stage-2 copy the tests that need the new feature fail (expected); refusal tests pass trivially there.
Assumptions: 404 (path id) before 422 for /deployments/{id}?as_of=bad; 401 then 403 before 422; null `requires` may be 422 or read as absent; as_of bound moves only with 200/201 requests.
Run each module alone: cd stage-3 && python -m unittest tests.test_requires ; tests.test_as_of
