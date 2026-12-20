# Run Exposure Stage 2

From the repository root, build and start the standalone HTTP service with persistent state:

```sh
docker build -t exposure-stage2 -f stage-2/Dockerfile stage-2
docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-stage2-data:/data exposure-stage2
```

The service listens on `0.0.0.0:8080`. Check readiness with:

```sh
curl http://localhost:8080/health
```

Open `http://localhost:8080/dashboard` for the operations dashboard. Enter the ops token to load the fleet; the dashboard makes same-origin requests and does not load third-party resources.

The named Docker volume keeps SQLite state and completed idempotency responses across container restarts.
