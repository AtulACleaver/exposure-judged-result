# Run Exposure Stage 3

Stage 3 is a standalone HTTP service with SQLite-backed state and history. Set `KEY_DIR` to the external directory containing the pinned Stage 2 public key (for the local key pair from `stage-1/RUN.md`, this is `$HOME/.config/exposure-stage1-keys`). Build and start it with a persistent volume and a read-only public-key mount:

```sh
docker build -t exposure-stage3 -f stage-3/Dockerfile stage-3
docker run --rm -e PORT=8080 -e EXPOSURE_TRUSTED_STAGE2_PUBLIC_KEY_FILE=/run/keys/stage1-public.pem -e EXPOSURE_TRUSTED_STAGE1_PUBLIC_KEY_FILE=/run/keys/stage1-public.pem -p 8080:8080 -v exposure-stage3-data:/data -v "$KEY_DIR/stage1-public.pem:/run/keys/stage1-public.pem:ro" exposure-stage3
```

The service listens on `0.0.0.0:8080`. Check readiness with `curl http://localhost:8080/health`. Open `http://localhost:8080/dashboard` and enter the operations token for the state you loaded. For a disposable database with synthetic data, use the [seeded Stage 4 demo](../README.md#run-it-locally).

`POST /releases` accepts an optional `requires` list. Each item names a package in the release's ecosystem and a version range. `GET /exposures`, `GET /summary`, and `GET /deployments/{deployment_id}` accept `as_of=<day>` to read the recorded end-of-day state. The earliest available day after a Stage 2 import is the imported state's `high_day`.

Portable Stage 2 v2 imports use `EXPOSURE_TRUSTED_STAGE2_PUBLIC_KEY_FILE`; pin the corresponding PEM public key from the external Stage 2 signing pair. Stage 1 signed v2 imports use `EXPOSURE_TRUSTED_STAGE1_PUBLIC_KEY_FILE`. Both variables may point to the same public-key file when the services use the same externally provisioned pair. Mount trusted public keys read-only from outside the image. Never put private key material in the repository or image. Legacy Stage 1 v1 and Stage 2 v1 HMAC imports are accepted only on a database with the matching local HMAC secret.

Idempotent requests retain the original response status and serialized body bytes through signed Stage 2 v2 export/import; matching retries return those bytes verbatim. Mount the pinned public key read-only into the service when importing a Stage 2 v2 export. The named Docker volume preserves SQLite state, historical snapshots, and completed idempotency responses across container restarts.
