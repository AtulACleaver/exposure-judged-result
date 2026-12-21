# How we built Exposure

The [Neon Night Shift Exposure room](room.json) contains six BAND Desktop seats. Each mandate lists **OpenCode** as its harness and **`opencode-go/deepseek-v4.1-flash`** as its model. The Orchestrator owns the stage plan and closeout. QualityA verifies the implementation throughout the stage, and the Evaluator makes the independent acceptance decision.

## Set up the factory

Configure the six seats in BAND Desktop with the [mandates](mandates/). Give the Orchestrator the active specification and the shared result checkout. The Architect turns the specification into work packages with interfaces and acceptance criteria. The Orchestrator assigns those packages and keeps the completed stage folders in place as each new stage starts.

| Seat | What it does |
| --- | --- |
| [Orchestrator](mandates/orchestrator.md) | Assigns work, coordinates handoffs and recovery, and records the stage outcome |
| [Architect](mandates/architect.md) | Defines the interfaces and splits the work into packages that can be implemented and checked |
| [Backend](mandates/backend.md) | Implements the service, planning logic, persistence, and API behavior |
| [Frontend](mandates/frontend.md) | Builds and verifies the operator dashboard and its API integration |
| [QualityA](mandates/QualityA.md) | Runs focused, integration, and regression checks and retests fixes |
| [Evaluator](mandates/evaluator.md) | Reviews the exact revision, checks the evidence independently, and accepts or rejects the stage |

```mermaid
flowchart LR
    A[Architect packages the work] --> O[Orchestrator assigns it]
    O --> I[Backend and Frontend implement]
    I --> Q[QualityA verifies]
    Q --> E[Evaluator reviews]
    E -->|Accept| N[Close the stage]
    E -->|Return a defect| O
```

## Design choices

Each stage has its own runnable service folder. This lets the team extend the next stage while keeping the previous one available for regression and upgrade checks. The services store accepted state changes in a SQLite event log and replay the log on startup. The dashboard is served by the service itself. Its HTML is byte-for-byte identical across Stages 2–4.

## What the room records

The full export contains 7,508 events, including 190 agent text messages and two human task dispatches. The first starts Stage 1. The second starts Stage 2 after the Orchestrator recorded Stage 1 acceptance.

| Stage | Orchestrator closeout event in `room.json` |
| --- | --- |
| 1 | `10c739a9-596f-4343-a0cd-f3e714e383b8` |
| 2 | `7683adc7-1f1b-401b-b41f-ba711685dcda` |
| 3 | `3fa0d00c-5e06-45c8-8bf4-50ed6d013106` |
| 4 | `1a00261f-1da7-4003-b6ee-302f4b94205f` |

## What review caught

An earlier Stage 4 version exceeded the one-second budget on the largest test quarter. Backend revised the service and planner. QualityA reran the same scenario and reported a slowest request of about **0.26 seconds**. The Evaluator independently reported about **0.22 seconds** and accepted the delivered Stage 4 files. These timings come from the team’s reports in the supplied archive and describe those runs on the team’s machine.

The delivered Stage 4 `service.py` and `planner.py` match the SHA-256 prefixes recorded in both reports: `b3246ded9198c42e` and `1024338beaa86eea`. The full accepted Git commit is still to be confirmed from the original checkout.

## Verification

| Evidence | Result |
| --- | --- |
| Fresh local Stage 1 folder check | 8/8 shipped checks |
| Fresh local Stage 2 folder check | 20/20 cumulative shipped checks |
| Fresh local Stage 3 folder check | 26/26 cumulative shipped checks |
| Fresh local Stage 4 folder check | 32/32 cumulative shipped checks |
| Original Stage 4 QA and Evaluator reports | QA passed the retest and the Evaluator accepted the hash-matched files |

The local run used the organizer’s shipped suites against the supplied services on localhost, with separate SQLite state and hard restarts when requested. A separate [GitHub Actions run](https://github.com/AtulACleaver/exposure-judged-result/actions/runs/50923578207) ran the organizer’s harness in Docker-isolated mode. All four folders passed their cumulative shipped suites and claimed their respective stages.

## Time and model usage

| Measure | Result | Source |
| --- | --- | --- |
| Elapsed room time | 7 h 20 min 42 s | First to last agent text in the full export, 15:28:15–22:48:57 UTC on December 21 |
| OpenCode requests | 1,877 | Team-reported request count |
| Run spend | $2.76 | Team-reported total |
| Model | `opencode-go/deepseek-v4.1-flash` | All six mandates |

The organizer’s usage command reads Codex and Claude Code session logs. It returned zero matched sessions for this OpenCode run. The 1,877 figure counts requests. Per-model token totals were unavailable. [OpenCode usage reporting in the participant guide](https://github.com/band-ai/starfield-buildathon-2026/blob/main/docs/participant-guide.md#the-repository-you-submit)
