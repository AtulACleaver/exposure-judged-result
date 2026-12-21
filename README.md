# Neon Night Shift | Exposure

A security advisory lands. Which deployments are affected, and which upgrades fit the maintenance windows you have?

Exposure matches advisories to deployed package versions, tracks fleet risk, and proposes upgrades that fit the available windows. It also lets operators revisit an earlier day with or without the scans and advisory updates that arrived later.

**Dark Factory Hackathon · Exposure track · Skyz Dark Matter**

[Presentation PDF](docs/presentation/Neon%20Night%20Shift.pdf) · [Try the dashboard](#operator-dashboard) · [Run it locally](#run-it-locally) · [Read the factory report](FACTORY.md)

## What passed

The [BAND room](room.json) records acceptance of all four stages. The four delivered folders also passed their cumulative shipped suites in a fresh local run, for **86 passing test executions**. The Stage 4 folder passed **32 of 32**. Its delivered files match the hashes in the team’s independent evaluation report.

| Folder | What it adds | Suite 1 | Suite 2 | Suite 3 | Suite 4 | Total |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| [Stage 1](stage-1/RUN.md) | Fleet inventory, advisory matching, and upgrade plans | 8/8 | — | — | — | **8/8** |
| [Stage 2](stage-2/RUN.md) | Four package ecosystems, shared slots, and the operator dashboard | 8/8 | 12/12 | — | — | **20/20** |
| [Stage 3](stage-3/RUN.md) | Dependency-aware plans and historical reads | 8/8 | 12/12 | 6/6 | — | **26/26** |
| [Stage 4](stage-4/RUN.md) | Late scans, revised advisories, and accepted risk | 8/8 | 12/12 | 6/6 | 6/6 | **32/32** |

All four folders also passed the organizer’s [Docker-isolated shipped checks](https://github.com/AtulACleaver/exposure-judged-result/actions/runs/50923578207). See the [factory report](FACTORY.md#verification) for the scope of both runs.

## Operator dashboard

The original dashboard shows the current day, open exposures, overdue and exploited exposures, and fleet risk. Use the ecosystem filter to narrow the list. The dashboard is served by the application in Stages 2–4.

![Original Stage 4 dashboard on day 3 showing one open exposure and a fleet risk score of 425](docs/screenshots/stage-4-dashboard.png)

In a local synthetic run, a scan arrived on day 3 and showed that `demo-web` was already running the affected package version on day 1. The Stage 4 API returned different answers for the same day:

| Day 1 view | Open exposures | Fleet risk |
| --- | ---: | ---: |
| As known on day 1 | 0 | 0 |
| With the late scan included | 1 | 425 |

## Run it locally

From this repository root, with Docker running:

```sh
docker build -t exposure-stage-4 stage-4
docker run --rm -p 127.0.0.1:8080:8080 exposure-stage-4
```

Check [`/health`](http://127.0.0.1:8080/health), then open the [operator dashboard](http://127.0.0.1:8080/dashboard). Enter the operations token for the state you loaded. The [Stage 4 runbook](stage-4/RUN.md) covers service startup and restart behavior.

### Reproduce the BAND workflow

In BAND Desktop, open the **Orchestrator** and **Architect** seats and check **Permissions → Advanced permissions**. In our setup, these seats needed file access outside the result directory to read the official specifications in a separate checkout. Enable that access for the two seats if your setup uses the same layout, and limit it to the required folders where the runtime supports path scoping. [BAND agent permissions](https://docs.band.ai/band-desktop/agents#set-what-an-agent-may-do-in-band)

## How we built it

```mermaid
flowchart LR
    A[Security advisories] --> C[Match affected package versions]
    B[Deployment scans] --> C
    C --> D[Fleet dashboard]
    C --> E[Upgrade plan]
    F[Maintenance windows and dependencies] --> E
    C --> G[Historical exposure queries]
```

Six seats worked in BAND Desktop using OpenCode and `opencode-go/deepseek-v4.1-flash`. The room spans **7 h 20 min 42 s** from the first to the last agent text message. The team reported **$2.76** in spend and **1,877 OpenCode requests**. See the [factory report](FACTORY.md) for how the seats shared the work and caught a Stage 4 performance issue.

## Limitations and lessons from practice

- **Cost.** An earlier Codex practice run with GPT-6 Luna reached about $17 in estimated spend. We tightened the mandates and switched to OpenCode for the submitted run. The team reported **$2.76** and **1,877 requests** for that run. Per-model token totals were unavailable.
- **Agent loops.** In practice, agents sometimes repeated checks or status updates and took too long to advance. We revised the mandates to make handoffs explicit, track progress from evidence, and escalate stalled or duplicate work. See the [Orchestrator mandate](mandates/orchestrator.md).
- **Test scope.** All four folders passed the shipped Docker-isolated checks. The organizers run additional cases for judging.

## Human involvement

The [full BAND export](room.json) records two human text messages: the initial Stage 1 dispatch and one later message starting Stage 2. The Orchestrator had already recorded Stage 1 acceptance when that second message was sent. The team reports that the laptop went to sleep and the agents needed to be restarted. The second dispatch was sent to resume the work at Stage 2 after that interruption.

The challenge allows a dispatch per stage and limits human input during each stage to that dispatch. The room records the two messages and their order. The laptop sleep and agent restart are reported by the team. [Participant guide](https://github.com/band-ai/starfield-buildathon-2026/blob/main/docs/participant-guide.md#build-and-check-each-stage)
