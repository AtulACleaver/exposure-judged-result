# Run Exposure Stage 3

Stage 3 is a standalone HTTP service with SQLite-backed state and history. Build and start it with a persistent volume:

```sh
docker build -t exposure-stage3 -f stage-3/Dockerfile stage-3
docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-stage3-data:/data exposure-stage3
```

The service listens on `0.0.0.0:8080`. Check readiness with `curl http://localhost:8080/health`.

`POST /releases` accepts an optional `requires` list. Each item names a package in the release's ecosystem and a version range. `GET /exposures`, `GET /summary`, and `GET /deployments/{deployment_id}` accept `as_of=<day>` to read the recorded end-of-day state. The earliest available day after a Stage 2 import is the imported state's `high_day`.

Stage 2 imports require the export's local database HMAC. Stage 1 signed v2 imports retain the pinned Ed25519 verification configuration from Stage 2: set `EXPOSURE_TRUSTED_STAGE1_PUBLIC_KEY_FILE` to a PEM public-key file mounted read-only from outside the image. Never put private key material in the repository or image. Stage 1 legacy v1 HMAC imports are accepted only on a database with the matching HMAC secret.

The named Docker volume preserves SQLite state, historical snapshots, and completed idempotency responses across container restarts.
