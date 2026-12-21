# Stage 4 ledger (acting Lead). Spec: spec/stage-4.md. Base: main f4159b5 (stage-4/ = copy of stage-3/).

## Requirements
U1  POST /advisories/{id}/amendments (feed): body {day, ranges?, severity?}; day + at least one of ranges/severity; each as §7; 200 {"advisory": {...}}; Idempotency-Key as §12.
U2  POST /advisories/{id}/withdrawal (feed): body {day} only (extra field = 422); 200 {"advisory"}; Idempotency-Key.
U3  amending, withdrawing or flagging (§7) a withdrawn advisory is 409 withdrawn (state error step, after key check as stage-1 order 401,403,404,422,key,stale_time,409).
U4  advisory record always has amended_day (day of LAST amendment or null) and withdrawn_day (or null); shows current ranges and severity.
U5  amendments/withdrawal day follows §3 stale_time rule (every request except scans keeps "day not lower than highest accepted day").
U6  flag POST /advisories/{id}/exploited accepts optional since: int 0..flag.day else 422 validation_failed; since < advisory.published_day is 409 before_publication; exploited_day becomes since (else flag day). Flag of an already flagged advisory keeps stage-1 behaviour (state error) - recorded in D2.
U7  Exposures by moment: moment = (day, acceptance order). Deployment runs at a moment what its last scan up to that moment reported. Advisory has at a moment the ranges+severity of its last amendment up to then (or published values); covers nothing before publication or after withdrawal.
U8  An exposure runs from the moment rule 2 starts to hold until it stops; opened_day = day of its first moment; it may close and reopen (new exposure with new opened_day: D3).
U9  Rule 5: fix_by = opened_day + days(severity on the day read), day read = highest accepted day, or as_of. So an amended severity changes fix_by of open exposures (and as_of reads use severity at as_of).
U10 Open exposure = holds now. "Reading the past" (as_of) shows each day as known NOW including what a late scan received afterwards says.
U11 Late scans: scan day may be up to 14 below highest accepted day; lower is 409 stale_time; all other requests keep §3. A scan with a lower day than another scan of the same deployment changes what it runs only until the later scan (ordering of scans by day, then acceptance order). last_scan_day = highest scan day of the deployment.
U12 Late scan consequences: changes exposures, exposure intervals (opened_day moves earlier or later), summary/exposures as_of for days after the late scan day, deployment as_of reads.
U13 known (GET /exposures, /summary): integer from as_of to highest accepted day; else 422; known without as_of is 422 (checked after as_of; D2: parse order limit, after, as_of, known). Response shows day as_of as the service knew it at end of day known = replay of only requests accepted before the first accepted request with day > known (prefix by acceptance order).
U14 known = highest accepted day equals plain as_of read.
U15 known equal to as_of: later-accepted late scans (day <= as_of but accepted after a request with day > known) are NOT visible.
U16 /deployments/{id} does NOT take known (stage-4 spec names only /exposures and /summary): known there ignored or 422? (D4: unknown query parameter policy of stage 1-3 applies).
U17 POST /acceptances (team own deployments, ops): {deployment_id, advisory_id, until, day}; until a day >= day; 201 {"acceptance": {deployment_id, advisory_id, from=day, until}}; unknown deployment or other team's deployment (team) is 404 not_found; advisory with no open exposure of the deployment (incl unknown advisory) is 409 not_exposed; idempotent as §12.
U18 Accepted on day d: acceptance with from <= d <= until. Every exposure record carries accepted_until: highest until among acceptances covering the day read (highest accepted day, or as_of), else null.
U19 Accepted exposure: overdue false, weight 0 on that day; rule 4 (plans) does not count exposures accepted on the plan's day.
U20 Summary risk/counts reflect acceptance (weight 0; overdue not counted); as_of and known reads apply acceptances known then.
U21 Upgrades that fail: a plan upgrade not carried out; deployment keeps running what it ran; scanner reports a change only when there is one (§8). No new endpoint; the next plan day proposes again (one plan per day still holds). Stored plan response unchanged.
U22 Import of a stage-3 export: advisories never amended/withdrawn (amended_day, withdrawn_day null), no acceptances, quarter continues; recorded responses repeat byte-identically (no new fields in them); after import a scan dated before the highest day of the document is 409 stale_time (so no late scan below the imported highest day, not even within 14), and known must also be >= that day else 422 validation_failed (same floor as as_of).
U23 Stage-4 own export/import round trip: amendments, withdrawals, acceptances, late scans, known answers identical; journal replay identical after kill -9 (replay does not recompute plans).
U24 Planner starting policy of stage 3 with every open exposure accepted on the plan's day left off the list; planner better-than-baseline path also must exclude them (rule 4 count).
U25 Performance: all reads under 1 s at full volume (300 deployments x 30 packages, 600 advisories, 180 days) with 50 concurrent, including known reads, late scans and amendments; memory < 3 GiB; export < 1 s; import < 10 s.
U26 Existing behaviour unchanged where not mentioned: stage-1..3 checks all pass; record shapes gain only amended_day, withdrawn_day (advisory) and accepted_until (exposure).
U27 Dashboard: unchanged unless stage-4 spec says so (it does not).

## Decisions
D1 Moment order = (day, acceptance sequence). The journal keeps the acceptance sequence; known uses a sequence cutoff = first accepted request with day > known (bisect over running max day).
D2 Query parse order for /exposures: 401,403,404, limit, after, as_of, known (422s in that order). Flag of already exploited advisory: stage-1 rule unchanged.
D3 Reopened exposure after closing is a new exposure record with the new opened_day.
D4 /deployments/{id} ignores known as stage-3 ignores unknown params (to be confirmed by tests/spec reading by test-writer).

## Work items (draft, table updated below)
K1 advisory amendments/withdrawal/since: endpoints, records, 409s, idempotency   builder impl-2-backup   tests verifier
K2 temporal core: by-moment exposures, late scans, history rewrite, as_of consistent   builder impl-backup   tests test-writer
K3 known reads (sequence-cutoff replay views)   builder impl-backup (after K2)   tests test-writer
K4 acceptances + accepted_until + weight/overdue/summary   builder impl-2-backup (after K1)   tests verifier
K5 planner exclusion of accepted exposures   builder planner-backup   tests test-writer
K6 stage-3 import + stage-4 export/import round trip   builder impl-2-backup   tests test-writer
K7 Dockerfile/RUN.md/full checks/harness --stage 4   verifier

## Final status (acting Lead)
Decisions added: D5 error order (token, role, path, body, key, stale_time, state; amend/withdraw/flag: withdrawn, already_exploited, before_publication; acceptance: 404 then not_exposed); D6 not_exposed = no open exposure at the request's moment; D7 accepted exposures stay in open/exploited counts, only overdue and weight change; D8 equal amendment still sets amended_day; D9 refusals stored after the key check; D10 known not tested on /deployments; A1 flag since restates the past; stage-3 import floors scan day and known, not as_of alone.
Work items: K1 amendments/withdrawal/since (impl-backup, tests impl-2-backup c3a705f) merged; K2/K3 late scans, by-moment exposures, known (impl-backup 04c136e, tests test-writer 39317fa) merged; K4 acceptances (impl-2-backup 6582459, tests verifier 19cbc80) merged; K5 planner accepted exclusion (planner-backup 845f04a, tests test-writer 220a7ff) merged; K6 stage-3 import (impl-2-backup 4e2ea95, tests test-writer a4a902e) merged; F-K known summary delta (impl-backup 00b2561) merged; closing sweep test_closing4 (test-writer f573a39) merged; K7 RUN.md + full checks (verifier c1f2453) merged.
Main: c1f2453. Known gaps: planner worse than baseline in ~3% of random worlds (<=0.75%); many simultaneous plans for different days queue behind the lock (plan alone 0.48 s); heavy mixed stress with 84 in flight reaches 1.0-1.4 s (above the 50 in-flight limit).
