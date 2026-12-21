# Item E tests (stage-1 import) - test-writer
File: stage-2/tests/test_import_stage1.py (27 tests, ~7 s). Documents come from the frozen stage-1 service (stage-1/ run with
python -m app), driven through a scripted scenario (releases, advisories, scans, token change, exploited, change, plan, stored refusals).
Classes: Import (E1-E5: 204, plain ecosystem on every record, state continuity, exact replay without "ecosystem", restart, differential
follow-ups vs stage-1 restored from the same doc), Rejected (E6: junk/altered/truncated -> 422, state unchanged), Own (E7: stage-2 export
round trip with heron/crane/wren, yank, freeze).
Validated: against the stage-1-copy stage-2 code 18 pass; the 9 failures are all the missing "ecosystem"/yank/freeze behaviour.
Assumption: an altered stage-1 export (checksum) is 422 (E6 altered test).
