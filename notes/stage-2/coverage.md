# Stage 2 coverage S1-S31 (test-writer, on main 049e929)
| ID | Tests |
|---|---|
| S1 | test_ecosystems S1_* (default, every surface, 422, same name two ecosystems, scans); test_closing2 S12 mixed |
| S2 | test_ecosystems S2_*; test_import_stage1 E2_*; test_closing2 S12/S15 |
| S3 | test_ecosystems S3_*; test_closing2 S15 order after import |
| S4 | test_ecosystems S4_* (filter, limit/after, has_more, team); test_closing2 S3_S4 ordering + paging across ecosystems |
| S5 | test_ecosystems S5_* (ranges, 64 limit), test_versions_eco (unit); test_closing2 S9_S10_S11 grammar, S22 |
| S6 | test_ecosystems S6_*; test_versions_eco; test_closing2 S23 |
| S7 | test_ecosystems S7_* |
| S8 | test_versions_eco Plain; test_closing2 S8_plain_stays_strict |
| S9 | test_versions_eco Wren; test_closing2 S9_S10_S11 (HTTP) |
| S10 | test_versions_eco Heron; test_closing2 S9_S10_S11 (HTTP) |
| S11 | test_versions_eco Crane; test_closing2 S9_S10_S11 (HTTP) |
| S12 | test_planner (unit, slots); test_closing2 Slots S12_* (HTTP) |
| S13 | test_yanks_freezes S13_*; test_closing2 S13_* (running yanked release, other spelling) |
| S14 | test_yanks_freezes S14_*; test_closing2 S14_* (freeze+window, freeze frees slot) |
| S15 | test_import_stage1 E1-E5; test_closing2 AfterImport |
| S16 | test_dashboard s16_* |
| S17 | test_planner; test_closing2 S17_* (pass-over, release text) |
| S18 | test_planner R26 vs slot-aware baseline (unit only; no HTTP loss measure) |
| S19 | test_ecosystems S19_*; stage-1 suites |
| S20-S21 | test_ecosystems S1 duplicate in scan, S5 introduced<fixed |
| S22 | test_ecosystems S5 limit; test_closing2 S22 |
| S23 | test_ecosystems S6; test_closing2 S23 |
| S24 | test_closing2 S9_S10_S11 (+001 ok, -01 422) |
| S25 | test_ecosystems S4_invalid; test_closing2 S25 |
| S26 | test_yanks_freezes S13 same-spelling; test_closing2 S13 other spelling |
| S27 | test_yanks_freezes S13/S14 stale and key scope |
| S28 | test_yanks_freezes S14 (inclusive, stack, scans) |
| S29-S30 | test_import_stage1 E4, E6, E7 |
| S31 | test_dashboard s16_before_open/wrong_token |
No ID without a test. S18 is checked only in the planner unit tests.
