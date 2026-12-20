# W1/W4 tests (test-writer)
Approach: black-box HTTP via stage-1/tests/helpers.py (spawns `python -m app.server`, env PORT, DATA_DIR). One server per test class, /_test/reset before each test; persistence tests spawn their own and SIGKILL.
Decisions used: ledger D1-D5 (tokens body role|team_id, unknown query 422, same exposure on version change, key charset 0x21-0x7E).
Status: test_http_infra.py (62 tests) and test_http_domain.py (77 tests, R16-R25,R31,R32) written; all fail vs stub (server exits). Assumption noted: plan upgrades that are chosen for an exposed (dep,pkg) must be to a closing version (tests assert closer 1.2.0 where unique).
W2 tests (reassigned): tests/test_versions.py, tests/test_exposure.py + stubs app/versions.py, app/exposure.py; Engine API documented in stage-1/ARCHITECTURE.md. 37 tests, all error vs stubs in 0.03s.
