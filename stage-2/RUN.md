# Run Exposure Stage 2

Stage 2 accepts portable Stage 1 v2 exports only when their Ed25519 signature matches the public key pinned by the deployment. Place the corresponding PEM public key outside the repository. The local key-pair generation steps are in `stage-1/RUN.md`; transfer only `stage1-public.pem` to the Stage 2 host through a trusted deployment channel. Never mount the private signing key in Stage 2.

For the local pair generated with the Stage 1 instructions, set `KEY_DIR="$HOME/.config/exposure-stage1-keys"` in the shell used below. If a deployment stores the public key elsewhere, set `KEY_DIR` to that external key directory.

From the repository root, build and start the standalone HTTP service with persistent state and the read-only public-key mount:

```sh
docker build -t exposure-stage2 -f stage-2/Dockerfile stage-2
docker run --rm -e PORT=8080 -e EXPOSURE_TRUSTED_STAGE1_PUBLIC_KEY_FILE=/run/keys/stage1-public.pem -p 8080:8080 -v exposure-stage2-data:/data -v "$KEY_DIR/stage1-public.pem:/run/keys/stage1-public.pem:ro" exposure-stage2
```

The service listens on `0.0.0.0:8080`. Check readiness with:

```sh
curl http://localhost:8080/health
```

Open `http://localhost:8080/dashboard` for the operations dashboard. Enter the ops token to load the fleet; the dashboard makes same-origin requests and does not load third-party resources.

The named Docker volume keeps SQLite state and completed idempotency responses across container restarts.

Stage 1 v1 HMAC exports are accepted only on a database with the matching HMAC secret. Stage 2-native v1 exports retain their existing HMAC validation. Missing trust-key configuration, unknown signer IDs, invalid signatures, changed state, or invalid state all fail with `422 validation_failed` without changing the imported state.
