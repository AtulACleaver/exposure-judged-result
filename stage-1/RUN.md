# Run Exposure Stage 1

Stage 1 signs portable exports with an Ed25519 private key supplied by the deployment. Keep the private key outside the repository and mount it read-only. For a local exchange with Stage 2, create a test pair outside the repository (OpenSSL 1.1.1 or newer):

```sh
KEY_DIR="$HOME/.config/exposure-stage1-keys"
mkdir -p "$KEY_DIR"
chmod 700 "$KEY_DIR"
openssl genpkey -algorithm Ed25519 -out "$KEY_DIR/stage1-private.pem"
openssl pkey -in "$KEY_DIR/stage1-private.pem" -pubout -out "$KEY_DIR/stage1-public.pem"
chmod 600 "$KEY_DIR/stage1-private.pem"
```

Provision the same public key as the pinned Stage 2 trust key using a trusted deployment channel. Never copy the private key into the Stage 2 service, repository, image, or export document. For production, use the deployment's protected secret/key-management process instead of this ephemeral local pair.

From the repository root, build and start the HTTP service with persistent state and the read-only signing-key mount:

```sh
docker build -t exposure-stage1 -f stage-1/Dockerfile stage-1
docker run --rm -e PORT=8080 -e EXPOSURE_EXPORT_SIGNING_KEY_FILE=/run/keys/stage1-private.pem -p 8080:8080 -v exposure-stage1-data:/data -v "$KEY_DIR/stage1-private.pem:/run/keys/stage1-private.pem:ro" exposure-stage1
```

The service listens on `0.0.0.0:8080`. Check readiness with:

```sh
curl http://localhost:8080/health
```

For the operator dashboard, see the [Stage 4 demo](../README.md#run-it-locally).

The named Docker volume keeps SQLite state and completed idempotency responses across container restarts.

`GET /_test/export` emits `exposure-stage1-v2` with the canonical state digest, signer key ID, and Ed25519 signature. The key ID is the lowercase SHA-256 of the public key's DER SubjectPublicKeyInfo. Legacy v1 HMAC import remains available only when the matching database-local HMAC key is present.
