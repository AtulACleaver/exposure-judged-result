# Exposure factory

The six-seat Band Desktop room **Exposure Final Judging Session** developed the Exposure service through Stage 4. The closing decision is recorded in Evaluator Work #22 at commit `2fe3c8439e224e3c14750091c8ba5ac326f478fb`.

## Setup and roles

Create six distinct seats in Band Desktop. Point them at one shared result checkout and give them their role mandates. Keep the published specifications in a separate checkout. Use the stage brief to name the active requirements, starting commit, result path, handoff and acceptance criteria. Agree on the scope before starting a stage. All reviews should cite the same clean candidate SHA.

| Seat | Ownership |
| --- | --- |
| Orchestrator | Assign work, integrate changes, reconcile evidence, and close the stage |
| Architect | Translate the active specification into implementation and review requirements |
| Backend | Build the service and package it for a clean container |
| Frontend | Build and review the operator experience and packaged run instructions |
| QA | Verify the candidate independently and report evidence with coverage limits |
| Evaluator | Make the independent acceptance decision and return defects to the owner |

The tracked role files identify Codex. Four list GPT-6-Luna/high, with Backend expressly attributing those settings to dispatch instructions. Architect and Evaluator report the GPT-6 family through Codex app-server without an exact model ID. The kickoff specifies GPT-6-Luna/high. The export confirms the six named seats participated, but does not independently verify per-seat model IDs or effective effort.

## How the factory handles failures

Work assignments and a shared checkout let implementation and review use the same candidate. Exact-SHA reviews prevent evidence for a replaced candidate from carrying forward. In Stage 4 an earlier candidate timed out on the shipped small-quarter check. The next revision addressed history replay performance, and the final revision preserved the Stage 3 import history floor. QA, Frontend, and Evaluator rechecked the final revision.

Work #19 reported 78/78 focused assertions. Work #20 recorded packaged browser/operator verification. Work #22 recorded ACCEPT and an independent small-quarter pass in 74.08 seconds. The Evaluator and Orchestrator closeout messages are Band events 845ea917-915e-42e2-9841-77808a9ef057 and c036cd90-9013-4e24-8a10-f18a7e118f84. The Orchestrator recorded a WSL Docker build and health smoke and a shipped cumulative harness pass (report `f5e33466e85c420a9189a68c7b59208e`). Broader volume, concurrency and latency coverage remains unverified. The final code commit changes only `stage-4/service.py`; the Stage 1 through 3 trees match their state at `c3071d4`.

## Measured use

Band displayed an estimated agent cost of **$7.68** in the judged room during closeout review. The app labels this an estimate. The full judged export records 6 h 40 min 43.119 s between the first and last seat text messages. The usage tool found five matching sessions with 1,848,772 output tokens under gpt-6-luna. Seat attribution and completeness for the six-seat roster remain open. The observed cost is a Band estimate. Provider billing, saved-memory isolation and the official judging outcome are unverified.

## Human input during the run

The full Band export records nine owner messages. One dispatched all four stages, five answered structured agent questions, and three directed continuation or specific work. These eight follow-ups included scope and design choices and stage transitions. The transcript therefore does not support a dispatch-only autonomy claim. The detailed ledger is in [HUMAN-INPUT-AUDIT.md](HUMAN-INPUT-AUDIT.md).
