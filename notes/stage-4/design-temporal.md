# Stage 4 temporal design (implementer-backup, owner of history.py) — design only, no code yet

## Observations that make it cheap
1. Moments are ordered by (day, acceptance seq). Only scans may arrive out of day order (<= 14 days late);
   every other request has day >= the highest day. So all non-scan changes only touch valid time >= their own day.
2. `known=K` = the prefix of the acceptance log before the first accepted request with day > K (cut c(K)).
   Everything before c(K) has day <= K; every NON-scan request after it has day > K >= as_of, so it cannot change
   what day as_of (<= K) looked like. Hence `known=K, as_of=D` differs from the plain `as_of=D` read ONLY by
   (a) late scans with day <= D accepted at/after c(K) (their day is in [K-13, K] because of the 14-day rule), and
   (b) retroactive exploit flags (`since` < flag day) accepted at/after c(K) with since <= D.
   When neither exists (the common case) a known read is the plain as_of read: same cached tables.

## Data (all journaled as ordinary state ops, so restart/export/import are identical)
- `seq`: every accepted day-carrying request gets seq = previous+1 (journal record carries it; replay and
  snapshots restore it). `hist_rise` {"%08d": {day, seq}}: one record each time the highest day rises
  (<= 180 records). c(K) = seq of the first rise with day > K (bisect), else infinity.
- Advisory timeline per advisory (in the advisory record): `versions` = [[from_day, ranges, severity]] (amendments
  append; withdrawn_day). Exposure coverage at moment m = last entry with from_day <= m, none before publication
  or from withdrawn_day on. `exploited_day` = since (or day); also keep `exploited_seq` for known.
- Deployment scans in `dep_hist` get a seq and are kept sorted by (day, seq) in the in-memory index
  (insort; bisect_right by day gives the last scan up to a day, ties by acceptance order).
  `last_scan_day` = max scan day. Late scan limit: day >= max(highest-14, imported floor), else 409 stale_time.
- Exposure rows (`exp_hist`, stage-3 shape plus): `tx_from` (seq that wrote it) and `tx_to` (seq that superseded
  it, null = current) and `accepted` is NOT stored. A row = one maximal run [opened_day, closed_day) of a pair
  with version/via segments. Plain reads use rows with tx_to null; known reads use tx_from < c <= tx_to-or-inf.
  Rows are only superseded by late scans (rare); ordinary opens/closes/segment updates edit the current row
  in place (they only touch days >= their own day, see 1).
- fix_by is no longer stored: opened_day + days(severity on the day read), severity from the advisory timeline
  (live read: current severity). Live `exposures` records keep opened_day (a late scan can move it earlier).
- Acceptances: collection `acceptances` per pair [(from, until)] (events, not late). accepted_until(day) =
  max until among those with from <= day <= until. accepted day => overdue false, weight 0.

## Late scan algorithm (scan day s < highest)
Insert the scan in the deployment's sorted list. Only valid time [s, e) changes, e = day of the next scan after
it (or infinity). Eras in [s, e): split at s, at e, and at advisory amend/withdraw days inside. For each era
compute the exposure set (running packages x candidate advisories by (eco, package), version cached by
versions.parse, via by via_map of that package set) = O(eras x 30 x ~6). For every pair in old-window U new-window:
rows before s are untouched, rows from e on are untouched, the window part is rebuilt, adjacent runs are merged
(opened_day = first moment of the merged run, a right-hand row that starts at e extends left), segments rewritten.
Superseded rows get tx_to = seq, new rows tx_from = seq. Cost ~ few ms, no whole-deployment rebuild. If the late
scan is also the dep's last scan the live `exposures` records (current packages) are updated like a normal scan.

## Reads
- Exposure list at (D, K?): same sorted-instance bisect paging as stage 3; row visible iff opened <= D < closed
  and visibility(cut); version/via from segments; exploited = exploited_day <= D (and exploited_seq < c for known);
  overdue = D > fix_by(D) and not accepted(D); accepted_until from the pair's acceptances.
- Summary at D: per-day table (stage 3 F1). Breakpoints per row: opened/closed, fix_by+1 (and amend days where
  severity changes fix_by), exploited day, criticality changes, acceptance from / until+1. Late scan or retro flag
  at day s lowers `valid` to s (the table prefix < s stays); refill covers days >= s from open_now plus rows closed
  after s (recent_closed kept sorted by insort). Superseded rows are excluded from the table.
- Known summary with a non-empty delta (see 2): table[D] minus contributions at D of current rows created after
  the cut, plus those of superseded rows visible at the cut (via a log of rewritten rows indexed by the late
  scan's day: only scans with day in [K-13, D] and seq >= c matter), plus a recomputation of rows of advisories
  flagged retroactively after the cut. Result cached by (K, D, history version).
- Known listing with a non-empty delta: the same paging with the visibility filter on rows (few rows differ).

## Limits
- Memory: one extra record per rise + per-row tx fields + a segment entry per amendment day: ~+5% on the
  1.2 GiB measured for stage 3 (180d x 300 x 30). Late scans add rows, bounded by the number of late scans.
- Time: ordinary requests as stage 3; late scan a few ms under the global lock; cold known/as_of read <= the
  one-time table build (0.08 s measured) or the delta correction (< 0.05 s expected).
- Restart: everything above is in journaled collections; derived indexes (Hist, tables, open_now) rebuild from them.
- Import of a stage-3 export: seeded like stage 2 (no amendments, no acceptances); floor = its highest day for
  late scans and for `known` (422 below).

## Open questions for the lead (assumed answers in brackets)
1. Two requests of the same `day`: accepted order decides ("[yes, seq]").
2. `known` reads of /exposures with an `accepted_until`: acceptances count only when accepted before the cut ([yes]).
3. Late scan to a deployment whose later scan is on the same day: ordering by seq ([later acceptance wins]).
4. Is a rejected (409/422) request ever a "request accepted"? [no, only 200/201 move the cut].
