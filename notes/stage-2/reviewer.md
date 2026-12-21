# Reviewer notes (stage 2)

## Item A versions 2c8d95c - ACCEPTED, merged (S5-S11, S20-S24, D1)
- tests.test_versions_eco 50/50; full stage-2 suite 334/334 (run by me).
- Own reference check (checks/rev/vref.py, outside repo; written from the spec text with a different structure than the implementation): per ecosystem 40,000 random strings incl. invalid ones (64-char cap, 9/10-digit runs, leading zeros, empty identifiers, bad suffixes, double hyphens, empty revision/epoch) compared for validity, then pairwise ordering of ~1,500 valid versions (wren numeric-vs-alnum, prefix older, build ignored; heron dev<a<b<rc<none<post, zero padding, epoch; crane ~ < end < letters < . < +, empty digit runs as 0, revision 0 == absent, leading zeros). 0 differences. Range equal-version bounds (heron 1.0/1.0.0, crane 1.2/1.2-0, wren builds) -> invalid (S21).
- Tests-first: 0d3c31c (test-writer) precedes builder 2c8d95c.
- Not yet covered (plumbing items): S20 duplicate scan entries, S23 already_released through HTTP.

## Stage 2 integrated (B-F) + RUN.md: implementer-2 c9c51ee, verifier 23cbd23 - ACCEPTED, merged
- e3218ed rejected for one failing test (test_E5 message text); c9c51ee adds the 9a96ab7 fix. All 11 test modules run one by one on c9c51ee by me: all pass (550). 23cbd23 = c9c51ee + stage-2/RUN.md only.
- Own checks (scripts in checks/rev, outside repo): random API model across plain/heron/crane/wren (60 seeds x 70 steps: same-version spellings, exposures, filter, summary, yanks, freezes, rule 3, own slot counter, rule 4): 0 mismatches; real stage-1 export imported (39 recorded responses byte-identical, tamper 422, restart identical); dashboard in headless Edge (bad/team/feed/empty token, summary, first 50 rows, filter, refresh, no external host); full volume 1000-slot plan 0.04-0.08 s, 50 concurrent max 0.085 s, kill -9 restart byte-identical.
- stage-1/ unchanged.
