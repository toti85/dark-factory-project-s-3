# Project S – Dark Factory (BAND) – Exposure

**Team:** Project S (solo: Zsolt Szup, with an AI factory)
**Track:** exposure · **Event:** Dark Factory Hackathon (Starfield Labs × BAND), December 2026

This repository is the output of one unattended run of our factory: six coding-agent seats in a
Band Desktop room that planned, built, reviewed and gated each stage of the Exposure service.
The only human input in the submitted run was one dispatch message naming all four spec files
(2026-12-19 17:28:36 UTC). Nobody wrote to the room or touched the repository after that until the lead's final report.

## How to read this repository
| Path | What it is |
|---|---|
| `FACTORY.md` | the factory: seats, design choices and why, what failed in practice, measured time and cost, how bad work is caught |
| `mandates/` | one generic mandate per seat (`lead`, `builder`, `spec-reviewer`, `ops-reviewer`, `backup-codex`, `backup`); each starts with its harness and model |
| `room.json` | the full room, downloaded from Band unchanged |
| `usage.json` | tokens per model for the Claude Code seats of the submitted run (`harness usage`, non-seat sessions excluded); OpenCode seats are reported in `FACTORY.md` |
| `stage-1/` … `stage-4/` | one complete, independently buildable service per stage folder (`Dockerfile`, `RUN.md`, source) |

## Result of the submitted run
- **Factory verdict:** all four stages FINISHED – each by two independent approvals of the same revision
  (spec reviewer GLM-5.3, ops reviewer Claude Opus) plus a green network-isolated check:
  stage 1 `81f8777` (round 2), stage 2 `dd566db` (round 1), stage 3 `e3b52ca` (after one rejected round), stage 4 `e179fb8` (round 1).
- **Isolated harness** (`harness run --track exposure --all --mode isolated`, shipped checks only):
  `stage-1/` … `stage-4/` each claim their stage. The shipped checks are a portion of the judging tests.
- **Wall-clock:** 3 h 24 min 26 s from the first to the last seat message in `room.json` (17:28:13 → 20:52:40 UTC); dispatch 17:28:36, lead's final report 20:49:55.
- **Reviews:** 2 rejected rounds (stage 1: 1, stage 3: 1) · **takeovers:** 0 · **human interventions:** 0.
- **Open risks the band itself reported** (left as they are): re-serialised 180-day imports are close to the 10 s limit
  (8.1 s at stage 4, 9.63 s at stage 3); the stage-3 planner has a 700 ms deadline that could leave rule 4 unmet on
  adversarial inputs; a stage-2 advisory response without `ecosystem` was seen once and not reproduced; the dashboard
  was checked at DOM level, not in a real browser; a re-serialised stage-2 export is rejected with 422; the builder once
  ran the harness itself at stage 3 (treated as indicative only).

## Run a stage
Each `stage-N/RUN.md` is authoritative. The services are written in Go (standard library only); the image build compiles
and runs the unit tests, and the running service needs no network. In short, from `stage-N/`:
```sh
docker build -t exposure-stage-N . && docker run -d --name exposure-stage-N -e PORT=8080 -p 8080:8080 exposure-stage-N
```
`GET /health` answers 200 once the service is ready; state lives in `/data` (append-only journal, fsynced before each response).
