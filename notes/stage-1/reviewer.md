# Reviewer notes, stage 1

## W1 (builder: teddy23ai/implementer, tests: shateelion/test-writer)
Status: waiting for the builder's revision. No tests run by me yet.
Tests-first: 4ef2af0 and bafafcb were both pushed while origin/implementer was still at ec8ad17 (configuration only, no W1 code).

Gaps I raised on 4ef2af0:
- G1 R27 stale_time refusal stored: covered in bafafcb, read and agreed.
- G2 R15/R27 /tokens refusals replay: covered in bafafcb, read and agreed.
- G3 R9 torn last journal line: covered in bafafcb, read and agreed (also checks appends after the torn tail).
- G4 R27 body 422 does not use up the key: decided in ledger D6, test STILL OWED by test-writer.
- D4 replaced by D4' (0x20-0x7E, space allowed): "has space" and "a b" cases STILL TO CHANGE.
Check both owed items before accepting W1.

To probe by hand at review: ledger D4', D6, D7 ($DATA_DIR/journal.log); 50 concurrent mutations under 1 s each; kill -9 during writes.

## W4
Tests at 7712078 (test_http_domain.py), not reviewed yet.
