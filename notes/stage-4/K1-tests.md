# K1 tests (advisory amendments, withdrawals, since)
Author: implementer-2-backup. File: stage-4/tests/test_advisory_changes.py (~80 tests, names test_K1_*).
Older copies updated (shape grew): stage-4/tests/test_domain.py, four advisory exact-shape assertions
(R17_shape, R18_exploited, R24_get_returns_what_was_posted, R25_exploited_response_is_the_full_advisory) gained
`amended_day: None, withdrawn_day: None`. Other copies only read exploited_day.
Against the stage-3 code: new module red (404 on new routes, 422 unknown `since`, missing fields); test_domain red on those 4 only.
Restart tests use Server(data_dir).start() like test_closing.
