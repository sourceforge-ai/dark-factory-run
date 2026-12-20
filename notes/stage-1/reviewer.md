# Reviewer notes, stage 1

## W1 (builder: teddy23ai/implementer, tests: shateelion/test-writer 4ef2af0)
Status: waiting for the builder's revision. Tests-first baseline: 4ef2af0; no builder commit for W1 existed when this was written.

Gaps found reading 4ef2af0 against spec.md (nothing run yet):
- G1 R27: no test that a `stale_time` refusal is recorded (same key + other body must be 409 idempotency_key_reuse).
- G2 R15/R27: no test that the /tokens unknown-team 404 and token_taken refusals replay.
- G3 R9: no test of a torn last journal line on restart.
- G4 R27: a 422 body does not reach the key check (§4 order), so whether it uses up the key is undecided and untested.
- D4 rejects keys with a space; §12 limits only the length (1 to 200 characters). Asked lead.

To probe by hand at review: the gaps above, 50 concurrent mutations under 1 s each, kill -9 during writes.
