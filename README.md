# Neon Night Shift | Exposure

Neon Night Shift is a six-agent software factory built in BAND Desktop. The Architect turned each spec into work packages, the Orchestrator coordinated the handoffs, and the Backend and Frontend seats built the service. QualityA checked the work and the Evaluator independently accepted each stage before the Orchestrator advanced.

We tested that workflow by building Exposure, which matches security advisories to deployments, plans upgrades around maintenance windows, and shows how late scans change the risk operators saw on an earlier day.

**Dark Factory Hackathon · Exposure track · Skyz Dark Matter**

[Presentation PDF](docs/presentation/Neon%20Night%20Shift.pdf) · [Run it locally](#run-it-locally) · [Factory report](FACTORY.md)

## What passed

All four folders passed the organizer’s shipped suites in [Docker isolation](https://github.com/AtulACleaver/exposure-judged-result/actions/runs/50923578207). In a separate local run, the Stage 4 folder passed all 32 cumulative checks.

| Stage | What it adds | Local checks |
| --- | --- | ---: |
| [1](stage-1/RUN.md) | Fleet inventory, advisory matching, upgrade plans | 8/8 |
| [2](stage-2/RUN.md) | Four package ecosystems, shared maintenance slots, dashboard | 20/20 |
| [3](stage-3/RUN.md) | Dependency-aware plans and historical reads | 26/26 |
| [4](stage-4/RUN.md) | Late scans, advisory revisions, accepted risk | 32/32 |

The counts are cumulative. The organizers run additional cases for judging.

## Operator dashboard

![Stage 4 dashboard on day 3 with one open exposure and a fleet risk score of 425](docs/screenshots/stage-4-dashboard.png)

In the sample run, a scan arrived on day 3 and showed that `demo-web` was already affected on day 1. The day 1 view went from zero known exposures to one when the API included that later scan. The fleet risk score moved from 0 to 425.

## Run it locally

From the repository root, with Docker running:

```sh
docker build -t exposure-stage-4 stage-4
docker run --rm -p 127.0.0.1:8080:8080 exposure-stage-4
```

Check [service health](http://127.0.0.1:8080/health), then open the [dashboard](http://127.0.0.1:8080/dashboard). Enter the operations token for the state you loaded. The [Stage 4 runbook](stage-4/RUN.md) covers startup and restarts.

To reproduce the BAND setup, open **Permissions → Advanced permissions** for the Orchestrator and Architect. If the specs are in a separate checkout, enable file access outside the result directory for those two seats. Scope access to the required folders where BAND supports it. [BAND permissions guide](https://docs.band.ai/band-desktop/agents#set-what-an-agent-may-do-in-band)

## What we learned

- **Cost.** The earlier Codex practice run cost about $17. We switched to OpenCode for the submitted run.
- **Repeated checks.** Agents spent too long repeating checks and status updates. We made handoffs clearer so each seat knew when to pass the work on.
- **Approval pauses.** The Codex practice run took about 27 hours. We gave the agents one prompt to work through every stage in order without asking us for approval. They still paused to ask if they should continue. We made the next step explicit in the Orchestrator’s mandate. Once QA checked the work and the Evaluator accepted the stage, the Orchestrator could start the next one on its own.

The six seats ran DeepSeek V4.1 Flash through OpenCode Go. The submitted run took **7 h 20 min 42 s**, and we reported **$2.76** and **1,877 requests**.

The [BAND export](room.json) records two human task messages. One starts Stage 1. The other resumes work at Stage 2 after Stage 1 was accepted. The team reports that the laptop went to sleep and the agents had to be restarted. The Orchestrator’s mandate already assigned it the remaining stages, subject to QA and independent acceptance. The room records no separate dispatch for Stage 3 or 4. The [factory report](FACTORY.md#dispatch-record) explains how that compares with the guide.

## Tools we used

- **Submitted factory.** BAND Desktop, OpenCode, OpenCode Go, and DeepSeek V4.1 Flash (`opencode-go/deepseek-v4.1-flash`).
- **Exposure.** Python 3.12, SQLite, Docker, and a dashboard written in HTML, CSS, and JavaScript.
- **Delivery and testing.** Git, GitHub, GitHub Actions, GitHub Pages, Playwright, and the organizer’s Exposure challenge harness.
- **Practice run.** OpenAI Codex with GPT-6 Luna and Python `cryptography` in the earlier Exposure implementation.
