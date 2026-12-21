# Reviewer notes (stage 2)

## Item A versions 2c8d95c - ACCEPTED, merged (S5-S11, S20-S24, D1)
- tests.test_versions_eco 50/50; full stage-2 suite 334/334 (run by me).
- Own reference check (checks/rev/vref.py, outside repo; written from the spec text with a different structure than the implementation): per ecosystem 40,000 random strings incl. invalid ones (64-char cap, 9/10-digit runs, leading zeros, empty identifiers, bad suffixes, double hyphens, empty revision/epoch) compared for validity, then pairwise ordering of ~1,500 valid versions (wren numeric-vs-alnum, prefix older, build ignored; heron dev<a<b<rc<none<post, zero padding, epoch; crane ~ < end < letters < . < +, empty digit runs as 0, revision 0 == absent, leading zeros). 0 differences. Range equal-version bounds (heron 1.0/1.0.0, crane 1.2/1.2-0, wren builds) -> invalid (S21).
- Tests-first: 0d3c31c (test-writer) precedes builder 2c8d95c.
- Not yet covered (plumbing items): S20 duplicate scan entries, S23 already_released through HTTP.
