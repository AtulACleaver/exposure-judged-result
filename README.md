# Exposure

**Track:** Exposure. **Entry owner:** Atul Anand. The registered team name has not been verified.

Exposure tracks deployed software, advisory exposure, and daily upgrade plans. The published challenge has four implementation stages. This submission covers the Band run that accepted Stage 4 at `2fe3c8439e224e3c14750091c8ba5ac326f478fb`.

| Folder | Service |
| --- | --- |
| [stage-1](stage-1/RUN.md) | Fleet, releases, advisories, scans, exposures, and daily patch plans |
| [stage-2](stage-2/RUN.md) | Four package ecosystems, shared maintenance slots, and the operator dashboard |
| [stage-3](stage-3/RUN.md) | Dependency requirements, exposure provenance, and historical reads |
| [stage-4](stage-4/RUN.md) | Advisory amendments and withdrawals, late scans, accepted risk, and failed upgrades |

Each folder has its own Dockerfile and runbook. Use the corresponding runbook to build and start a stage. For factory setup and verification history, see [FACTORY.md](FACTORY.md).

The shipped Stage 4 harness run passed the four cumulative suites (8/8, 12/12, 6/6, 6/6). This was a host-mode run of the Stage 4 candidate. The room also records independent QA, browser review and Evaluator acceptance on that commit. The official judging result and a fresh-clone isolated run across all four folders remain unverified.

[HUMAN-INPUT-AUDIT.md](HUMAN-INPUT-AUDIT.md) records the kickoff and eight owner follow-ups from the full judged Band export.
