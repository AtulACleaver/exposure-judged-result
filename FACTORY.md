# How we built Exposure

Six agents worked in [one BAND room](room.json). All six used OpenCode with DeepSeek V4.1 Flash through OpenCode Go. The model ID was `opencode-go/deepseek-v4.1-flash`.

## Set up the factory

Give each seat its [mandate](mandates/). Give the Orchestrator the current spec and access to the shared repository. Follow the [BAND permissions setup](README.md#run-it-locally) if the specs live in a separate directory.

| Seat | Responsibility |
| --- | --- |
| [Orchestrator](mandates/orchestrator.md) | Assigns work, handles blockers, and closes each stage |
| [Architect](mandates/architect.md) | Turns the spec into work packages with interfaces and acceptance criteria |
| [Backend](mandates/backend.md) | Builds the service, planner, and persistence |
| [Frontend](mandates/frontend.md) | Builds the dashboard and connects it to the service |
| [QualityA](mandates/QualityA.md) | Runs checks and retests fixes |
| [Evaluator](mandates/evaluator.md) | Independently checks the delivered files and decides whether to accept the stage |

QA checks the work. The Evaluator must accept it before the Orchestrator moves on. The agents copy the completed folder to start the next stage. That keeps each version runnable. On startup, each service replays its SQLite event log.

## What review caught

An early Stage 4 build broke the **one-second** request limit on the largest test quarter. Backend fixed the service and planner. QualityA reran the test and reported a slowest request of **0.26 seconds**. The Evaluator ran it independently, recorded **0.22 seconds**, and accepted the fix.

The delivered `service.py` and `planner.py` match the reported SHA-256 prefixes, `b3246ded9198c42e` and `1024338beaa86eea`. We still need the original checkout to confirm the accepted Git revision.

## Verification

The [Docker-isolated run](https://github.com/AtulACleaver/exposure-judged-result/actions/runs/50923578207) claimed all four stages on the shipped checks. The separate [local results](README.md#what-passed) cover the cumulative suites for each folder.

Search [`room.json`](room.json) for these IDs to see where the Orchestrator closed each stage.

| Stage | Closeout event |
| --- | --- |
| 1 | `10c739a9-596f-4343-a0cd-f3e714e383b8` |
| 2 | `7683adc7-1f1b-401b-b41f-ba711685dcda` |
| 3 | `3fa0d00c-5e06-45c8-8bf4-50ed6d013106` |
| 4 | `1a00261f-1da7-4003-b6ee-302f4b94205f` |

## Dispatch record

The room records two human task messages. The first started Stage 1. After the Evaluator accepted it, the laptop went to sleep, according to the team. We restarted the agents and sent the Stage 2 task. The Orchestrator then led Stages 3 and 4 under its standing mandate.

The guide allows one dispatch per stage or one opening message naming all four specs. Our first message named Stage 1. We sent no separate dispatch for Stage 3 or 4. [Participant guide](https://github.com/band-ai/starfield-buildathon-2026/blob/main/docs/participant-guide.md#build-and-check-each-stage)

## Time and usage

![$2.76](docs/highlights/spend.svg) reported model spend · ![7 h 20 min 42 s](docs/highlights/elapsed.svg) elapsed · ![1,877](docs/highlights/requests.svg) OpenCode requests

Our practice run relied on one long prompt and cost about **$17**. We put the handoff and approval rules in the mandates. Those rules guided the agents through all four stages and helped cut repeat work. We think that helped lower the cost.

We measured elapsed time from the first agent text to the last. The team reported the spend and request count. The organizer’s exporter reads Claude Code and Codex logs only. It found zero sessions for this OpenCode run in [`usage.json`](usage.json). We had no per-model token totals. [Usage reporting rules](https://github.com/band-ai/starfield-buildathon-2026/blob/main/docs/participant-guide.md#the-repository-you-submit)

After the run, we added a provider line to each submitted mandate to show where the model ran.
