# W1 tests (test-writer, run 3)
Black-box HTTP: stage-1/tests/helpers.py starts `python -m app` (PORT, DATA_DIR) and stage-1/tests/test_http_infra.py (R7-R9,R16-R22,R37-R47). Stub app/__main__.py exits 1.
Carried over from run 2 with the accumulated fixes (D4' key charset 0x20-0x7E, D6 pre-key refusals not stored, D7 journal.log torn tail, altered export 422, deep nesting 422, percent-decoded ids).
Run: cd stage-1 && python -m unittest tests.test_http_infra
