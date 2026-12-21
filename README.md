# FORGE ZERO: Starfield x BAND Dark Factory

**Team:** FORGE ZERO (Elion Shate, Theodore L., Ridwan Ambali)
**Track:** `exposure`
**What this repository is:** the result of one dark run. A band of coding-agent seats in Band Desktop built the four stages of the Exposure service from the specifications, one stage at a time. The seats wrote the code; the people on the team set the seats up and sent the dispatch.

## How to read this repository

| Path | What it holds |
|---|---|
| [`FACTORY.md`](FACTORY.md) | The factory: seats, models, how work moves from specification to verdict, how bad results are caught, time and cost. Start here. |
| [`mandates/`](mandates/) | One mandate per seat in the room: seven primary seats, six backups and a heartbeat. Each starts with the seat's harness and model. A backup follows its seat's mandate while it acts. |
| [`room.json`](room.json) | The room, downloaded unchanged from Band. It holds the whole collaboration: the handoffs between seats, the reviews and the rejections. |
| [`usage.json`](usage.json) | Tokens used per model, read from the Claude Code and Codex session logs on each host. |
| [`stage-1/`](stage-1/) to [`stage-4/`](stage-4/) | One complete, buildable service per stage. Each has its `Dockerfile`, `RUN.md` and source, and carries the previous stage forward. |
| [`notes/`](notes/) | The seats' working notes: ledgers, per-item notes, reviewer verdicts, coverage maps and measurements. They show why each decision was made. |

## The run in brief

- **Seats and models:** Lead, Test Writer and Verifier run Claude Code on `claude-sonnet-5-5`. Planner and Reviewer run Claude Code on `claude-opus-5-5`. The two Implementers run Codex on `gpt-6-sol`. The seats ran on three machines and shared work through one Git remote.
- **Process:** each stage starts with two independent requirement lists, one from the Lead and one from the Test Writer. Tests are written by a seat other than the builder, before the code. Only the Reviewer merges, and the Verifier runs the cumulative checks in isolation.
- **Dark run:** the dispatch was the task given to the Lead. Seats never ask a person anything. `FACTORY.md` lists the moments where a person did step in, including a seat reassignment after a provider limit.
- **Timing and cost:** measured figures, and the known limits of the final service, are in `FACTORY.md`.

## Running a stage

Each stage folder is self-contained. Build and start it by following its `RUN.md`. Each service is used only over HTTP.
