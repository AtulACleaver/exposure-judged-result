# How we built Exposure

Six seats worked in one BAND Desktop room, **Exposure Final Judging Session**. The room records acceptance for all four stages. QA and the Evaluator reviewed the candidate commits before the Orchestrator closed each stage. Evaluator Work #22 accepted Stage 4 at [`2fe3c84`](https://github.com/AtulACleaver/exposure-judged-result/commit/2fe3c8439e224e3c14750091c8ba5ac326f478fb).

## Set up the room

Create six BAND seats and give each its [mandate](mandates/). Point the seats at the same result checkout and keep the challenge specifications in a separate checkout. At each stage, the Orchestrator hands off the active specification, starting commit, owner, and acceptance criteria. Builders report the full candidate SHA. QA and the Evaluator use it to tie their evidence to the revision that would ship.

| Seat | What it owns |
| --- | --- |
| [Orchestrator](mandates/exposure-orchestrator.md) | Assigns work, integrates changes, and records the stage decision |
| [Architect](mandates/exposure-architect.md) | Turns the active specification into an implementation contract |
| [Backend](mandates/exposure-backend.md) | Builds and packages the service |
| [Frontend](mandates/exposure-frontend.md) | Builds and reviews the dashboard and operator experience |
| [QA](mandates/exposure-qa.md) | Checks the candidate and reports commands, results, and coverage limits |
| [Evaluator](mandates/exposure-evaluator.md) | Reviews the candidate independently and returns concrete defects |

```mermaid
flowchart LR
    O[Orchestrator] --> A[Architect]
    A --> B[Backend and Frontend]
    B --> C[Candidate commit]
    C --> Q[QA checks]
    C --> E[Evaluator review]
    Q --> D{Both approve the same commit?}
    E --> D
    D -->|Yes| F[Close the stage]
    D -->|No| B
```

Codex was the agent harness. Four mandates list GPT-6-Luna at high effort. The Architect and Evaluator records identify the GPT-6 family and do not expose exact model IDs.

## What review caught

Review caught a timeout in an earlier Stage 4 candidate. The final candidate improved history replay, preserved the earliest day available after a Stage 3 import, and passed the Evaluator’s small-quarter check.

| Evidence | Reported result |
| --- | --- |
| QA Work #19 | 78 of 78 focused assertions passed |
| Frontend Work #20 | Packaged dashboard checked in a browser |
| Evaluator Work #22 | Stage 4 accepted and small quarter completed in 74.08 seconds |
| Orchestrator closeout | WSL Docker build and health smoke passed. All 32 shipped checks passed in host mode across the four suites. |

The team also confirmed a fresh isolated run on a separate device, with all four stage folders passing.

| Stage | BAND closeout event |
| --- | --- |
| 1 | `4ddf02dd-076b-4803-89dc-455d4ec71b90` |
| 2 | `63644dcd-6ee4-4854-8aa1-3a6d55335e2c` |
| 3 | `fa4f7266-0b18-4b6d-b4d9-5c2095658bde` |
| 4 | `c036cd90-9013-4e24-8a10-f18a7e118f84` |

The Stage 4 Evaluator decision is event `845ea917-915e-42e2-9841-77808a9ef057`. See the [README test table](README.md#what-passed) for counts by suite.

## Time and cost

| Measure | Result | Source |
| --- | ---: | --- |
| First to last seat text message | 6 h 40 min 43.119 s | Full BAND room export |
| Estimated room spend | **$17.03** | BAND Analytics, full-session cost grouped by room |
| Estimated room tokens | 678.4 million | BAND Analytics, rounded room total |
| Owner messages | 9 | Full BAND room export |

```mermaid
pie showData
    title Estimated spend by seat in USD
    "Backend" : 4.91
    "Orchestrator" : 4.58
    "Evaluator" : 2.49
    "Frontend" : 2.21
    "QA" : 1.76
    "Architect" : 1.07
```

The six displayed estimates add to **$17.02**. BAND shows **$17.03** for the room. Both values are estimates. BAND does not show room-scoped token counts by seat in this view. The $7.68 closeout estimate came from an earlier BAND view. The organizer’s harness matched six Codex sessions and recorded 2,036,012 output tokens under `gpt-6-luna`. The chart uses the full-session BAND Analytics figures.

[Download the seat cost CSV](docs/band-seat-costs.csv) · [View the BAND Analytics record](docs/band-analytics.json) · [View harness-generated usage](usage.json)

## Human input

One owner message dispatched all four stages. Five answered agent questions, and three directed continuation or specific work. The eight follow-ups included decisions and stage transitions, so this run did not meet the guide's dispatch-only autonomy condition. See the [human-input audit](HUMAN-INPUT-AUDIT.md) for the message ledger.
