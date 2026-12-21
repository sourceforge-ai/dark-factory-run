# F-P planner time at 180 days (planner-backup)
Profile (load_probe4.py 180, one plan, 1000 slots): open_views 0.027, accepted 0.008, planner 0.15-0.22, st.put 0.07-0.09; total 0.26-0.34 s. Steady-state is inside the target; the history-phase outlier of 0.85 s at day ~90 was one st.put taking 0.64 s = a full cyclic GC (gen2) triggered after plan() re-enabled the collector.
Change: app/__main__.py gc.set_threshold(200000, 1000000, 1000000) (older generations never scanned; state has no cycles). Probe 180 after: plan worst 0.446-0.509 (was 0.854), no st.put outlier. TIME_BUDGET 0.10 made no difference (planner is not budget-bound), kept 0.25.
Tests green (one at a time): test_planner4 27, test_planner 62, test_http_plans 17, test_http_plans3 6.
Not done: plan outside the lock (server.py, implementer's), requirement index cache (planner not the bottleneck). Concurrent rounds (84 requests) still 0.75-1.2 s: serialised behind one lock.
