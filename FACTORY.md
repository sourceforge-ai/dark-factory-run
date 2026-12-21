# FORGE ZERO factory blueprint

FORGE ZERO turns one stage specification into a buildable release. A different team can reuse the same seven [seat mandates](mandates/) by replacing the stage brief, acceptance criteria and verification command. The Exposure run used one Band room, three hosts and one shared Git remote.

## 1. Set up the seats

Give each host a copy of the organizer’s kickoff repository, a clone of the result repository and its own provider login. Give each seat its own Band identity, Git author, writable branch and worktree. Load the corresponding mandate into that seat. The model identifiers and effort settings below are the primary configuration.

| Seat | Harness and model | Owns |
|---|---|---|
| Lead | Claude Code, `claude-sonnet-5-5`, medium | Requirements, assignments, dependencies, stage verdict |
| Test Writer | Claude Code, `claude-sonnet-5-5`, medium | Independent reading of the spec and tests written before implementation |
| Implementer and Implementer 2 | Two Codex seats, `gpt-6-sol`, medium | Separate implementation items and tests for other builders |
| Planner | Claude Code, `claude-opus-5-5`, high | Baseline decision policy and comparisons on fresh inputs |
| Reviewer | Claude Code, `claude-opus-5-5`, high | Independent acceptance and sole authority to merge implementation |
| Verifier | Claude Code, `claude-sonnet-5-5`, medium | Container, run instructions, harness, load and restart checks |

Theo hosted the Codex seats. Ridwan hosted the primary Lead and was assigned the primary Reviewer and Planner. Elion hosted Test Writer, Verifier and the backup seats. Spending the higher model tier on planning and review concentrated it on decisions that could invalidate later work.

Invite primaries, backups and the Heartbeat identity to the same Band room. In the dispatch, name the remote, active stage, seat handles, host paths, backup mapping and acting Reviewer. Before dispatch, test an addressed reply, an actual branch push from each writer and an isolated build from the Verifier’s host. These checks matter on separate machines with separate disks.

## 2. Move one stage from specification to verdict

1. Lead and Test Writer independently enumerate the current stage’s requirements. Lead reconciles their lists in a committed ledger. Each row names a requirement, owner, independent test author, dependencies, files touched, current revision and status. Schedule disjoint files in parallel. Push the ledger whenever an assignment changes. [Example ledger](https://github.com/sourceforge-ai/dark-factory-run/blob/e6101d7af163934f849ac2d9bd35fefcd5a6a152/notes/stage-4/ledger.md)
2. The test author commits a failing check. Lead sends the builder the requirement text, paths, base revision and test commit in a direct Band mention. Builders may write tests for each other. This removed the queue that formed behind a single Test Writer in practice.
3. Builder posts the implementation commit. Reviewer fetches that revision, reruns its tests, probes the service and checks gaps against the ledger. A rejection names the requirement, observed result and reproduction. Only the acting Reviewer accepts the fix and merges it.
4. Verifier builds the merged revision and runs the cumulative harness in isolation. For Exposure, from the kickoff checkout run `python -m harness run --track exposure --repo <result-checkout> --stage N --mode isolated --out <new-output-directory>`. Run heavy checks in sequence. Lead records the revision, coverage, results and outstanding risks. Once the stage passes, freeze its folder, copy it forward and open the next specification.

## 3. Recover from a bad result or an unavailable seat

A green suite can miss a requirement at the service boundary. In Stage 3, the planner understood dependency constraints but the HTTP handler discarded them. Reviewer rejected a two-slot plan that broke installed dependencies. The fix passed that request by proposing no change and passed the three-slot case by returning compatible upgrades. Keep the failed request as a regression check and require independent re-review. [Review and corrected behavior](notes/stage-3/reviewer.md)

After two unsuccessful approaches or three rejections on an item, Lead changes the approach, splits or reassigns the item, or records the blocker. For a silent seat, check its pushed branch after 15 minutes and resend the complete handoff once if it has not advanced. A replacement fetches the ledger and latest commits, confirms ownership in the room and resumes the first unfinished item. Only one Reviewer may merge at a time.

For this run, a Windows scheduled task sent a Band heartbeat every 15 minutes. Configure the timer and seat mappings on the host when rebuilding. `mandates/` holds a mandate for every seat in the room: the seven primaries, the six backups (the dispatch named no Verifier backup) and the Heartbeat. A backup follows its seat's mandate while acting; the heartbeat stops posting once the acting Lead posts its `FINAL REPORT`. A reported five-hour provider limit triggered Lead failover four minutes after dispatch. A human later reassigned seats, and command approvals also required intervention.

## 4. Measure delivery and cost

Record the dispatch, stage verdicts, verified application revision and room export. Collect provider usage on each host for the same run window and reconcile session IDs before calculating a total. Report subscription spend and API-equivalent valuations separately.

In run 3, dispatch at 00:43:48 UTC and the acting Lead’s final report at 06:09:14 UTC on December 21 give **5 h 25 min** to deliver four stages. The reused room’s first agent text through its last automated heartbeat spans **11 h 58 min**. From dispatch to the final report, Elion’s host spent **$61.72 API-equivalent**: $61.66 of Claude Sonnet 5.5 across the seats on that host, and $0.06 of Claude Haiku 5.5 for the heartbeat. The work ran on Claude subscriptions, so this is a valuation at list prices, not money paid. `usage.json` merges Elion’s and Ridwan’s hosts and comes to **$89.11** at the harness’s prices ($71.43 Sonnet 5.5, $17.68 Opus 5.5). It counts whole sessions, so it also holds run 2’s turns from 19:28 UTC on December 20 and the primaries’ replies after the run. Theo’s Codex seats and the heartbeat are not in it.

The Verifier recorded a cumulative isolated pass on application revision `ee6716c`. Final run instructions and notes are at `d63b66d`. Multiple simultaneous large plans could still queue past one second. Keep both the passing workload and the known limit with the stage verdict. [Verifier’s measurements](notes/stage-4/verifier.md) and [coverage ledger](notes/stage-4/coverage.md)
