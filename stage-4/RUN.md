# Run Exposure Stage 4

Stage 4 is a standalone HTTP service with SQLite-backed state and history. Build and start it with a persistent volume. Stage 3 native imports authenticate with the local HMAC stored in that same database, so preserve the database file or volume with the export:

```sh
docker build -t exposure-stage4 -f stage-4/Dockerfile stage-4
docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-stage4-data:/data exposure-stage4
```

The service listens on `0.0.0.0:8080`. Check readiness with `curl http://localhost:8080/health`. Open `http://localhost:8080/dashboard` and enter the operations token for the state you loaded. For synthetic data, choose the [read-only browser replay](../README.md#try-the-read-only-replay) or run the [seeded Stage 4 service](../README.md#run-it-locally).

`POST /releases` accepts an optional `requires` list. Each item names a package in the release's ecosystem and a version range. `GET /exposures`, `GET /summary`, and `GET /deployments/{deployment_id}` accept `as_of=<day>` to read the end-of-day state. `GET /exposures` and `/summary` also accept `known=<day>` with `as_of` to reproduce what the service knew at that earlier knowledge cutoff. The earliest available day after a Stage 3 import is the imported state's `high_day`.

Stage 3 native exports use the Stage 3 database-local HMAC and can be imported only by a database with the matching local HMAC secret. For a portable Stage 2 v2 export, follow the [Stage 3 import instructions](../stage-3/RUN.md) first. Never put private key material in the repository or image.

Idempotent requests retain the original response status and serialized body bytes through Stage 3 import; matching retries return those bytes verbatim. The named Docker volume preserves SQLite state, historical snapshots, and completed idempotency responses across container restarts.

Feed operators can amend an advisory with `POST /advisories/{id}/amendments` or withdraw it with `/withdrawal`. Exploit reports accept optional `since`. Scans may be up to 14 days late. Teams or ops can record accepted risk with `POST /acceptances`; accepted exposures carry `accepted_until`, do not count as overdue, and contribute zero risk for covered days.
