# Run Exposure Stage 1

From the repository root, build and start the HTTP service with persistent state:

```sh
docker build -t exposure-stage1 -f stage-1/Dockerfile stage-1
docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-stage1-data:/data exposure-stage1
```

The service listens on `0.0.0.0:8080`. Check readiness with:

```sh
curl http://localhost:8080/health
```

The named Docker volume keeps SQLite state and completed idempotency responses across container restarts.
