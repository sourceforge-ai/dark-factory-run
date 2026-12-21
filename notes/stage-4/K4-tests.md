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

## Shape growth: advisory `amended_day` / `withdrawn_day` (always present, null by default)
- test_domain.py: the four advisory record literals/key set gain "amended_day": None, "withdrawn_day": None.
- test_import_stage1.py `strip_eco` and test_import_stage2.py `strip`: also drop amended_day/withdrawn_day (old exports and old servers have none).
- test_import_stage2.py I1 replay check: replayed (pre-export) bodies carry neither amended_day nor withdrawn_day (nor accepted_until).
- test_import_stage3.py (test-writer's, not in my tree): I did not touch it.
- test_via.py (T3 key-set assert) gains accepted_until.
