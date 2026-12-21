# Run Exposure Stage 2

Stage 2 uses an externally provisioned Ed25519 key pair for portable exports. Generate and protect the key pair outside this repository as documented in the [Stage 1 runbook](../stage-1/RUN.md). Mount the private key only in the Stage 2 exporter, and mount the matching public key wherever Stage 1 v2 or Stage 2 v2 imports are verified. Never add the private key to the image or repository.

From the repository root, set `KEY_DIR` to the external directory containing `stage1-private.pem` and `stage1-public.pem`, then build and start the service:

```sh
docker build -t exposure-stage2 -f stage-2/Dockerfile stage-2
docker run --rm -e PORT=8080 -e EXPOSURE_EXPORT_SIGNING_KEY_FILE=/run/keys/stage1-private.pem -e EXPOSURE_TRUSTED_STAGE1_PUBLIC_KEY_FILE=/run/keys/stage1-public.pem -e EXPOSURE_TRUSTED_STAGE2_PUBLIC_KEY_FILE=/run/keys/stage1-public.pem -p 8080:8080 -v exposure-stage2-data:/data -v "$KEY_DIR/stage1-private.pem:/run/keys/stage1-private.pem:ro" -v "$KEY_DIR/stage1-public.pem:/run/keys/stage1-public.pem:ro" exposure-stage2
```

The service listens on `0.0.0.0:8080`. Check readiness with `curl http://localhost:8080/health`, then open `http://localhost:8080/dashboard`. Enter the operations token for the state you loaded. For a seeded example, use the [Stage 4 demo](../README.md#run-it-locally).

New `GET /_test/export` documents use `exposure-stage2-v2`: canonical state digest plus an Ed25519 signature and signer key ID. Stage 3 verifies this signature with its pinned `EXPOSURE_TRUSTED_STAGE2_PUBLIC_KEY_FILE`. Legacy `exposure-stage2-v1` imports are accepted only on a database with the matching local HMAC key. Stage 1 signed v2 imports also require their pinned public key. Invalid signatures, key IDs, changed state, or invalid state fail with `422 validation_failed` without changing the imported state.

Idempotent requests retain the original response status and serialized body bytes. Matching retries return those bytes verbatim, and Stage 2 v2 exports carry them into Stage 3. The named Docker volume preserves SQLite state and completed idempotency responses across container restarts.
