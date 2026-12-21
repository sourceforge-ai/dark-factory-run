# Stage 1 coverage map (ledger R1-R48 -> tests), base b14c818
Files: I=test_http_infra, P=test_http_plans, L=test_planner, D=test_domain (domain HTTP), E=test_exposure (engine unit), C=test_closing (this sweep).
(Older test names carry run-2 R-numbers; this map is by content.)
R1 D scans-only. R2 D,E range boundaries/multiple ranges/numeric order. R3 P,L. R4 P,L (count == min(slots, closable pairs)). R5 D,E,C FixByNeverMoves.
R6 I,D day type. R7 none (Dockerfile/RUN.md build is the verifier's check). R8 C Volume (half scale only). R9 I kill -9, torn journal, restart replay; C Volume restart.
R10 I,D. R11 I Days. R12 P. R13 I,E. R14 D,E. R15 I,E,C.
R16 I. R17 I. R18 I,C CheckOrder. R19 I Reset. R20 I Auth. R21 I. R22 I Tokens, C. 
R23 D. R24 D. R25 D. R26 D (atomic unknown_release). R27 D. R28 D,C.
R29 D,E,C (fix_by table, strict overdue). R30 D,E,C (same exposure on in-range version change, reopen = new). R31 D,C paging. R32 P,D,C. R33 P,L. R34 D,E,C. R35 D,E,C. R36 L quality vs section 14; no end-to-end quarter simulation in tests.
R37 I,C RetryScope. R38 I,C. R39 I,C TamperedImport. R40 I,C. R41 I,C. R42 I,C.
R43 I,C. R44 D,C. R45 I,C. R46 I,C ResetClearsHistory. R47 I (trailing newline). R48 D,C.
Not covered: R7 (Docker build and start with -e PORT); R8 at the full stated volume (300 deployments, 3000 releases, 600 advisories, 180 days; the run-2 file test_http_load.py is not on main, C.Volume is half scale); R36 end-to-end quarter loss.
