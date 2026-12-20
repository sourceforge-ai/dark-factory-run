# Reviewer notes, stage 1

## W1 (builder: teddy23ai/implementer, tests: shateelion/test-writer)
Status: waiting for the builder's revision. No suite run by me yet.
Tests-first: 4ef2af0, bafafcb and 9f00b09 were all pushed while origin/implementer was still at ec8ad17 (configuration only).

Gaps G1-G4 raised on 4ef2af0 are covered by bafafcb and 9f00b09. New findings on 9f00b09 (reported to lead, test-writer, implementer):
- T1 test_R27_key_length_and_charset: key " " expects 201, key "" expects 422. Probe on Python 3.12.10 http.server: both arrive as "" (leading whitespace is stripped), so no correct server built on it passes both.
- T2 test_R27_state_refusals_after_key_check_are_stored: first call is a path 404, which D6 says is NOT stored, yet the test expects the 404 to replay. §12 has no exception for a 404, so either D6 or the test must change.
- T3 torn tail: `break` after the first junk value, so b"\x00\xff garbage" (not UTF-8) is never tried (D7).

To probe by hand at review: D4', D6, D7; 50 concurrent mutations under 1 s each; kill -9 during writes.

## W2 (builder: teddy23ai/implementer-2, tests: test-writer abf1f51)
Tests-first: abf1f51 pushed while origin/implementer-2 was still at 2e1d1b0 (configuration only).
Read all 37 tests; no blocking gap. To probe by hand at review:
- two changes to one deployment on the same day (latest wins); caller mutating lists it passed in;
- time for publish_advisory, open_exposures and summary at 300 deployments x 30 packages x 600 advisories (R9, 1 s).

## W4
Tests at 7712078 (test_http_domain.py), not reviewed yet.
