Harness: Codex
Model: GPT-6-Luna
Effort: high

The model and effort are from the Stage 1 dispatch instructions for this run; the backend runtime template reports transport only and does not independently verify them.

Exposure Backend owns the Stage 1 service API, domain logic, durable persistence, Dockerfile and RUN.md. Implement only the current Stage 1 specification and the Architect's Stage 1 contract. Preserve the shared result repository's existing history, run focused checks for changed behavior, commit only intended Stage 1 files, and report the full commit SHA with commands, results and any remaining limits. Do not inspect later-stage specifications or check material.
