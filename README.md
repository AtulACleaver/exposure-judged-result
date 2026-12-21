# Exposure | Neon Night Shift

A security advisory lands. Which deployments are affected, and what can you upgrade in the maintenance windows you have?

Exposure matches advisories to the software running on your fleet. It shows which deployments need attention, proposes upgrades that fit the available windows, and lets you replay what operators knew before a late scan arrived.

**Skyz Dark Matter · Dark Factory Hackathon · Exposure track**

[Watch the BAND walkthrough](#video-walkthrough) · [Presentation PDF](docs/presentation/Neon%20Night%20Shift.pdf) · [Open the live demo](https://atulacleaver.github.io/exposure-judged-result/) · [Run the Stage 4 service](#run-it-locally) · [Read the factory report](FACTORY.md)

## What passed

The BAND team accepted **4 of 4 stages**. At the final Stage 4 commit [`2fe3c84`](https://github.com/AtulACleaver/exposure-judged-result/commit/2fe3c8439e224e3c14750091c8ba5ac326f478fb), the team reported **32 of 32 shipped harness checks** in host mode. QA separately reported **78 of 78 focused assertions**. The team also confirmed that **all four stages passed a fresh isolated run on a separate device**.

| Stage | What it added | Shipped harness |
| --- | --- | ---: |
| [1 · Foundations](stage-1/RUN.md) | Fleet inventory, advisory matching, and daily upgrade plans | 8/8 |
| [2 · Ecosystems](stage-2/RUN.md) | Four package ecosystems, shared maintenance slots, and the dashboard | 12/12 |
| [3 · Dependencies](stage-3/RUN.md) | Dependency-aware plans, exposure provenance, and historical queries | 6/6 |
| [4 · Time and risk](stage-4/RUN.md) | Late scans, advisory revisions, accepted risk, and upgrade outcome tracking | 6/6 |

See the [factory report](FACTORY.md#what-review-caught) for the review evidence and the [human-input audit](HUMAN-INPUT-AUDIT.md) for the kickoff and eight follow-ups.

## Video walkthrough

[Play the walkthrough from 0:03](https://atulacleaver.github.io/exposure-judged-result/walkthrough.html) · [Open on YouTube](https://www.youtube.com/watch?v=z0xezCqs_hk&t=3s)

The 1:45 walkthrough shows the Stage 4 handoff in BAND and the Exposure dashboard.

## Try the read-only replay

Open [the live demo](https://atulacleaver.github.io/exposure-judged-result/) in your browser. You can also download [the standalone HTML file](demo/replay/index.html) using GitHub’s **Download raw file** button and open it offline. The replay uses three snapshots from a synthetic Stage 4 run. Use **Day 1 · As known then** and **Day 1 · After late scan** to compare the same day before and after the scanner report arrived.

[![Fleet Risk Replay showing an open exposure, a risk score of 425, and the event timeline](docs/screenshots/risk-replay-overview.jpg)](docs/screenshots/risk-replay-overview.jpg)

| Day 1 view | Open exposures | Fleet risk |
| --- | ---: | ---: |
| As known on day 1 | 0 | 0 |
| With the late scan included | 1 | 425 |

The scan arrived on day 3 and showed that `demo-web` was running the affected version on day 1. Use the chart to switch snapshots, or download the sample JSON from the page. [Stage 4 API results](demo/results.json)

<details>
<summary>See the dashboard before the scan arrived</summary>

![The day-one snapshot shows zero open exposures and zero fleet risk](docs/screenshots/risk-replay-before.jpg)

</details>

## Run it locally

From the repository root, build and start the Stage 4 demo with Docker:

```sh
docker build -t exposure-demo stage-4
docker run --rm -it \
  -p 127.0.0.1:8080:8080 \
  -e EXPOSURE_DEMO_BIND=0.0.0.0 \
  -v "$PWD/demo:/demo:ro" \
  exposure-demo python /demo/run.py
```

Open [the Stage 4 dashboard](http://127.0.0.1:8080/dashboard), enter `demo-ops`, and select **Open dashboard**. It uses the same synthetic fleet and a temporary SQLite database. Press `Ctrl+C` when you’re done.

To compare the two day-1 snapshots through the API:

```sh
curl -fsS -H 'Authorization: Bearer demo-ops' 'http://127.0.0.1:8080/summary?as_of=1&known=1'
curl -fsS -H 'Authorization: Bearer demo-ops' 'http://127.0.0.1:8080/summary?as_of=1'
```

[Stage 4 runbook](stage-4/RUN.md) · [Synthetic fixture](demo/run.py) · [Original dashboard screenshot](docs/screenshots/fleet-exposure.png)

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

Six agents worked in **BAND Desktop** with **Codex**. The room ran for **6 h 40 min** between its first and last agent text messages. BAND Analytics estimates **$17.03** for the room. The service uses Python 3.12 and SQLite, with a browser dashboard packaged alongside it in Docker.

[Factory report and cost chart](FACTORY.md) · [Seat cost data](docs/band-seat-costs.csv) · [Official Exposure specs](https://github.com/band-ai/starfield-buildathon-2026/tree/main/challenges/exposure/spec) · [Implementation briefs](briefs/)
