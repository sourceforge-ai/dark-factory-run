# W1/W4 tests (test-writer)
Approach: black-box HTTP via stage-1/tests/helpers.py (spawns `python -m app.server`, env PORT, DATA_DIR). One server per test class, /_test/reset before each test; persistence tests spawn their own and SIGKILL.
Decisions used: ledger D1-D5 (tokens body role|team_id, unknown query 422, same exposure on version change, key charset 0x21-0x7E).
Status: test_http_infra.py written (62 tests, all fail vs stub exiting 1, ~14s total, each <2s). test_http_domain.py: pending.
