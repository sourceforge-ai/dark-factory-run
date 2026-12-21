# K4 tests (verifier): acceptances
New: stage-4/tests/test_acceptances.py (79 tests): request shape/roles/validation/check order, not_exposed, stale_time,
idempotency (refusals stored, 422 not), reads (accepted_until, weight 0, overdue off, summary, as_of intervals, highest until,
new exposure of same pair), plans (rule 4 / starter list omit accepted exposures), kill -9 and export/import.
Edits to older stage-4 test copies (shape growth only: `accepted_until` on exposure records):
- test_closing.py `xp()`: exposure dict gets "accepted_until": None
- test_exposure.py: literal exposure (line ~41) and key list (r29) gain accepted_until
- test_ecosystems.py: exposure key set gains accepted_until
- test_import_stage1.py `strip_eco`, test_import_stage2.py `strip` default keys: also drop accepted_until (old exports have none);
  stage-2 replay check also asserts replayed bodies carry no accepted_until.
Assumptions: not stored: 422 only; 404-vs-stale_time order not tested; stale_time tested before not_exposed.
Against the stage-3 copy every test needing /acceptances fails (expected).
