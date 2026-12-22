# How we built Exposure

Six seats worked in [one BAND room](room.json). They ran OpenCode with DeepSeek V4.1 Flash through OpenCode Go. The configured model ID was `opencode-go/deepseek-v4.1-flash`.

## Set up the factory

Configure the seats with the [mandates](mandates/) and give the Orchestrator the active spec and shared result checkout. Follow the [BAND permissions setup](README.md#run-it-locally) if the specs live in a separate directory.

| Seat | Responsibility |
| --- | --- |
| [Orchestrator](mandates/orchestrator.md) | Assigns work, handles blockers, and closes each stage |
| [Architect](mandates/architect.md) | Turns the spec into work packages with interfaces and acceptance criteria |
| [Backend](mandates/backend.md) | Builds the service, planner, and persistence |
| [Frontend](mandates/frontend.md) | Builds the dashboard and connects it to the service |
| [QualityA](mandates/QualityA.md) | Runs checks and retests fixes |
| [Evaluator](mandates/evaluator.md) | Independently checks the delivered files and decides whether to accept the stage |

The Orchestrator advances after QA checks the work and the Evaluator explicitly accepts it. The band keeps each completed stage runnable in its own folder and extends a copy for the next stage. Each service replays its SQLite event log on startup.

## What review caught

The first Stage 4 candidate exceeded the one-second budget on the largest test quarter. Backend revised the service and planner. QualityA reported a slowest request of about **0.26 seconds** on the retest. The Evaluator independently reported about **0.22 seconds** and accepted the files. Both timings come from the original run reports.

The delivered `service.py` and `planner.py` match the reported SHA-256 prefixes, `b3246ded9198c42e` and `1024338beaa86eea`. We still need the original checkout to confirm the accepted Git revision.

## Verification

The [Docker-isolated run](https://github.com/AtulACleaver/exposure-judged-result/actions/runs/50923578207) claimed all four stages on the shipped checks. The separate [local results](README.md#what-passed) cover the cumulative suites for each folder.

Find the Orchestrator’s closeouts in [`room.json`](room.json) by event ID:

| Stage | Closeout event |
| --- | --- |
| 1 | `10c739a9-596f-4343-a0cd-f3e714e383b8` |
| 2 | `7683adc7-1f1b-401b-b41f-ba711685dcda` |
| 3 | `3fa0d00c-5e06-45c8-8bf4-50ed6d013106` |
| 4 | `1a00261f-1da7-4003-b6ee-302f4b94205f` |

## Dispatch record

The Orchestrator’s mandate calls for the lead to carry the work through all required stages after the first dispatch, with independent acceptance before each promotion. The room records two human task messages. The first starts Stage 1. The second resumes the run at Stage 2 after Stage 1 was accepted. The team reports that the laptop went to sleep and the agents had to be restarted.

The guide allows a separate dispatch for each stage or a single upfront dispatch naming all four spec files. The room shows neither a separate dispatch for Stage 3 or 4 nor an opening message naming all four specs. The band continued through Stage 4 under the Orchestrator’s standing mandate. [Participant guide](https://github.com/band-ai/starfield-buildathon-2026/blob/main/docs/participant-guide.md#build-and-check-each-stage)

## Time and usage

The room ran for **7 h 20 min 42 s**, measured from the first to the last agent text. The team reported **$2.76** in spend and **1,877 OpenCode requests**. The organizer’s exporter reads Claude Code and Codex logs, so the generated [`usage.json`](usage.json) has zero matched sessions for this OpenCode run. Per-model token totals were unavailable. [Usage reporting rules](https://github.com/band-ai/starfield-buildathon-2026/blob/main/docs/participant-guide.md#the-repository-you-submit)

The standalone provider lines were added to the submission copies of the mandates to document where the model ran.
