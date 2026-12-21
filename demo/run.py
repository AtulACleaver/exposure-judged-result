"""Run Stage 4 against a fresh, disposable database and a synthetic fleet."""

import json
import os
import signal
import sys
import tempfile
import threading
from pathlib import Path
from urllib.request import Request, urlopen


def seed(base_url):
    def request(path, *, token=None, key=None, data=None):
        headers = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if key is not None:
            headers["Idempotency-Key"] = key
        body = None
        if data is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(data).encode()
        with urlopen(Request(base_url + path, data=body, headers=headers), timeout=5) as response:
            return json.load(response) if response.status != 204 else None

    request("/_test/reset", data={
        "teams": [{"team_id": "demo", "token": "demo-team"}],
        "deployments": [{"deployment_id": "demo-web", "team_id": "demo",
                         "criticality": 5, "windows": [1, 3, 5]}],
        "feed_token": "demo-feed", "scanner_token": "demo-scan", "ops_token": "demo-ops",
    })
    for version in ("1.0.0", "1.1.0"):
        request("/releases", token="demo-feed", key=f"release-{version}",
                data={"package": "demo-http", "version": version, "day": 0})
    request("/advisories", token="demo-feed", key="advisory-1", data={
        "advisory_id": "demo-1", "package": "demo-http", "severity": 85,
        "likelihood": 100, "day": 1, "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
    })
    request("/releases", token="demo-feed", key="day-3", data={
        "package": "demo-worker", "version": "2.0.0", "day": 3,
    })
    request("/deployments/demo-web/scans", token="demo-scan", key="late-scan", data={
        "day": 1, "packages": [{"package": "demo-http", "version": "1.0.0"}],
    })
    return {
        "today": request("/summary", token="demo-ops"),
        "day_1_with_current_knowledge": request("/summary?as_of=1", token="demo-ops"),
        "day_1_as_known_at_the_time": request("/summary?as_of=1&known=1", token="demo-ops"),
    }


def stop(_signum, _frame):
    raise KeyboardInterrupt


def main():
    with tempfile.TemporaryDirectory(prefix="exposure-demo-") as directory:
        os.environ["EXPOSURE_DB"] = str(Path(directory) / "demo.sqlite3")
        sys.path.insert(0, str(Path.cwd()))
        from service import Handler, ThreadingHTTPServer, db_connect

        db_connect().close()
        bind = os.environ.get("EXPOSURE_DEMO_BIND", "127.0.0.1")
        port = int(os.environ.get("EXPOSURE_DEMO_PORT", "8080"))
        signal.signal(signal.SIGTERM, stop)
        with ThreadingHTTPServer((bind, port), Handler) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                base_url = f"http://127.0.0.1:{server.server_port}"
                print(json.dumps(seed(base_url), indent=2), flush=True)
                print(f"Dashboard: {base_url}/dashboard (operations token: demo-ops)", flush=True)
                worker.join()
            except KeyboardInterrupt:
                pass
            finally:
                server.shutdown()
                worker.join()


if __name__ == "__main__":
    main()
