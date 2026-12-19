# FACTORY.md – how the Project S factory works

## 1. The idea
One rule drives the design: **nothing ships unless two independent reviewers from different
model vendors approved the exact revision, and a clean, network-isolated build passed.**
Models fail in correlated ways within a vendor (same blind spots, same over-confidence), so the
gate mixes vendors on purpose. The factory is generic: the mandates describe how seats take,
hand off, check and report work; the track only appears in the task pasted into the room.

## 2. Seats (all in one Band Desktop room)
| Seat | Harness | Model | Provider | Owns |
|---|---|---|---|---|
| Lead | Claude Code | claude-sonnet-5-5 | Anthropic (subscription) | plan, handoffs, the gate, watching for stalls, final report; writes no product code |
| Builder | Claude Code | claude-opus-5-5 | Anthropic (subscription) | source, build recipe and run instructions of the current stage |
| Spec Reviewer | OpenCode | openrouter/z-ai/glm-5.3 | OpenRouter (hosted, open-weight) | "does it do what the specification says, everywhere?" – own black-box checks from the spec |
| Ops Reviewer | Claude Code | claude-opus-5-5 | Anthropic (subscription) | "does it build, start and stay healthy on a clean machine?" – fresh clone, isolated build, limits, restarts |
| Backup Codex (1st backup) | Codex | gpt-6.3-astra | OpenAI (subscription) | takes over the work item of a stalled seat, same rules, same gate |
| Backup (2nd backup) | OpenCode | openrouter/minimax/minimax-m3 | OpenRouter (hosted, open-weight) | takes over if the first backup is also unavailable |

Setup: Band Desktop 0.6.3 on Ubuntu 24.04 (headless, `jamd` as a user service). Each seat's mandate
is live-linked as its owner instructions. Claude Code seats start through a launcher that disables
skills, slash commands and auto memory, so nothing outside `mandates/` shapes them; OpenCode seats
start with Claude-compatibility, sharing and auto-update off. Claude Code seats run in the `auto` permission mode
(Codex seats: approval `never`), so no seat ever waits on a human approval. Credentials never enter the repository.

## 3. Design choices and why
- **Two reviewers with different questions and different vendors.** The spec reviewer derives its
  own checks from the specification (protects against code written to the sample checks); the ops
  reviewer only trusts a fresh clone and an isolated container (protects against "works on my machine").
- **Deterministic gate** (lead mandate): a stage is finished only with (1) a committed revision id
  from the builder, (2) an approval from each reviewer, from two seats that did not build it,
  (3) a green isolated check. Same revision, same commands, same verdict rules every round.
- **Rounds and stopping.** A round is both reviewers' verdicts on the same revision id named by the lead;
  a verdict on an older revision does not count. Each review is proportionate and time-boxed (about
  25 minutes, a fixed probe set, no re-measuring unchanged code). The lead stops a stage only on proven
  stagnation – three consecutive complete rounds rejected for the same unresolved finding, or 45 minutes
  without a new revision – and records it as NOT finished with the evidence: a recorded blocker, never a false "done".
- **Stall watch and takeover.** Seats wake only when mentioned, so a seat whose model runs out of
  capacity goes silent. The lead keeps watching after every handoff; after 15 minutes without a
  message or commit, or on a limit/quota report, it hands the item to the first backup (Codex), then the second, with the full task.
  The lead reads both the room and the shared task board in its watch loop.
- **Plan before code for hard algorithmic requirements.** Before coding a non-trivial algorithm (a search, an
  optimisation, a scheduling problem) the builder posts a short plan: the approach, why it is complete, and why it fits
  the stated time and size limits with a worst-case estimate. The spec reviewer accepts it or refutes it with a concrete
  counterexample (an input answered wrongly, or a size within the limits that breaks the time limit). Only an accepted
  plan is built. (Added after the second run – see 4.)
- **Every rejection carries a counterexample.** A reviewer's doubt without an exact input, expected and observed result
  is a non-blocking note, so rounds are spent on real failures.
- **Reviewers never write code.** A reviewer's only output is a verdict; fixes come back through the
  builder. (Added after practice – see 4.)
- **Open-weight models where they are strong.** Reviewing and taking over are done by open-weight
  models through OpenRouter; building and operations review run on the strongest coding model (Claude Opus).

## 4. What failed in practice and what we changed
| Practice run | What happened | Change |
|---|---|---|
| Exposure stage 3 (practice room) | the Codex builder hit its 5-hour usage limit; the room went silent – nobody noticed, no blocker was recorded | stall watch + backup seat in the lead mandate; builder moved to Claude Code; Codex kept for one reviewer |
| Exposure stage 3, second attempt | the Qwen3-Coder spec reviewer stepped out of its role and committed code | the lead noticed in 14 s and handed the review to the backup; spec reviewer moved to GLM-5.3; "reviewers never write code" added to every review mandate |
| Exposure stage 2 and 4 | the ops reviewer rejected twice (a restart-recovery bug, an import error the samples did not exercise); the builder fixed the cause; re-review approved | none – this is the gate working |
| Backup on GitHub Copilot | the plan's included credits were used up, so it would have spent money | backup moved to an open-weight model on OpenRouter |
| First unattended full run (2026-12-18, previous room, archived) | only stage 1 was finished: the lead counted rounds per message instead of per revision, the ops reviewer kept re-measuring unchanged code, and the Codex ops seat hit its usage limit | a round = both verdicts on one named revision; proportionate, time-boxed reviews; stop only on proven stagnation; lead also watches the task board; ops moved to Claude Code (Opus), Codex became the first backup. That run is NOT the submission |
| Toy rehearsal before the second run | the ops seat failed to start (launcher not on PATH); the lead noticed after ~22 min and handed the review to backup-codex, which approved; both toy stages passed in their first round | launcher path fixed |
| Second unattended run (2026-12-19 02:06, previous room, archived) – stage 1 | the Opus ops reviewer stopped on a tool-permission prompt at 02:11 and never answered (its seat had been started in the default permission mode, the other Claude seats in `auto`); the lead handed the ops review to backup-codex at 02:35 | ops seat set to the same `auto` mode as the builder and verified in a separate setup room (fresh clone + network-less container, no prompt) before the third run |
| Second run – stages 2–3 | stage 1 and 2 finished; stage 3 was rejected in five rounds for the same root cause (an incomplete search in a planning algorithm, then over the time limit): the Sonnet builder patched symptoms each round; stage 4 never opened | builder moved to Claude Opus; "plan before code" with counterexample-based refutation added to the builder, spec-reviewer, backup and lead mandates. This third run is the submission |

## 5. Measured time and cost of the submitted run
- **wall-clock (from `room.json`):** first seat event 17:28:13.466 (seats joining the room) → last seat message 20:52:39.922 UTC =
  **3 h 24 min 26 s**; from the first seat action (lead, 17:28:41.186) it is 3 h 23 min 58 s. Dispatch 17:28:36.533; lead's final report 20:49:55.
- **per stage** (lead's handoff → lead's ruling):
  stage 1: 17:28 → 17:48 (**20 min**, 2 revisions, round 1 rejected by the ops reviewer – 50 concurrent list requests over 1 s – reproduced by the spec reviewer, fixed);
  stage 2: 17:48 → 18:05 (**17 min**, plan accepted, first round, both approve);
  stage 3: 18:05 → 19:52 (**107 min**, plan accepted at 18:08; round 1 rejected by the ops reviewer – limits broken at 180-day volume – fixed by compact history/persistence and a CPU-quota-aware runtime; one candidate withdrawn by the builder before any verdict counted);
  stage 4: 19:53 → 20:49 (**56 min**, plan accepted at 19:56, first round, both approve).
- **Claude Code seats:** see `usage.json`. `harness usage` scanned 16 local sessions; it keeps only the 3 seat sessions of this
  run (lead, builder, ops reviewer – each recorded in this room). Excluded with `--exclude`: the coordinator's own sessions on this
  machine (not seats) and Codex sessions from earlier days (the Codex backup did no work in this run): claude-opus-5-5 600,383 output tokens (builder + ops reviewer),
  claude-sonnet-5-5 146,027 (lead). List-price estimate (`band usage rooms`, not a bill): lead $2.97, builder $8.04, ops reviewer $2.20 → **$13.22**.
- **OpenCode seats** (not in usage.json): OpenRouter key usage before/after the run = **$4.16**, the GLM-5.3 spec reviewer
  (the backups were not needed).
- **total:** ≈ **$17.4** = $13.22 list-price equivalent for the Claude seats (they ran on a subscription, so this is not money spent)
  + $4.16 actually spent on OpenRouter.
- **review rejections:** 2 rounds (stage 1: 1 · stage 3: 1) · **plans:** 3 accepted, 0 refuted · **takeovers:** 0 · **human interventions:** 0.
- **For comparison (earlier runs, same task, archived):** first run – stage 1 only; second run – stages 1–2 in 1 h 55 min for ≈ $27.5, stage 3 not finished.

## 6. Notes on the submitted run, stated as facts
- **A reviewer looked around the workspace.** While searching for the specification and the check tool, the spec reviewer (GLM-5.3)
  listed the operator's `factory/` folder, which was inside the seats' workspace. It saw file names, three template lines of an
  operator README draft (the track name, the check command and a docker command), and a backup copy of its own mandate, byte-identical
  to the one it ran with (17:44, 19:14 and 20:40 UTC in `room.json`). According to our review of the room log, no seat read code,
  results or write-ups of an earlier run; the earlier run's repository and checks had been moved out of the workspace before
  dispatch. We report this so the organizers can judge it. Lesson: keep operator files outside the seats' workspace.
- **A test binary in history.** Commit `1da19f7` added a 6.8 MB compiled Go test binary (`stage-3/exposure.test`); the builder
  removed it in `6e27f18` and ignored test binaries from then on. History is never rewritten, so the blob stays in the history.
- **Open risks reported by the band** are listed in `README.md`; nothing was changed after the run.

## 7. How the factory catches bad work
- independent spec-derived checks (not the shipped samples), quoted requirement + reproduction per finding;
- fresh-clone, network-isolated, resource-constrained build-and-run, kept output directories;
- the lead rejects any approval that is not backed by evidence, and never lowers the gate;
- a stage folder never changes once the next spec is open; history is never rewritten.

## 8. Standing it up for another project
Create six Band agents, link `mandates/<seat>.md` as each agent's instructions, put them in one room,
paste the task with the specification files, and leave the room alone. Nothing in the mandates names a track.
