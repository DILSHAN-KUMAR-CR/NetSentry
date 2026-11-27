"""Measure authenticated API responsiveness during a real, isolated import."""

import argparse
import json
import os
import secrets
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
import httpx
from benchmark import generate


def check(frames):
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        password = secrets.token_urlsafe(32)
        env = {
            **os.environ,
            "DATABASE_URL": "sqlite:///" + (root / "db.sqlite").as_posix(),
            "NETSENTRY_DATA": str(root),
            "PYTHONPATH": "backend",
            "NETSENTRY_NEW_PASSWORD": password,
        }
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        for args in [["alembic", "upgrade", "head"], ["netsentry.cli", "create-user", "loadtest"]]:
            subprocess.run([sys.executable, "-m", *args], env=env, check=True, stdout=subprocess.DEVNULL)
        capture = root / "load.pcap"
        generate(capture, frames)
        services = []
        with (root / "services.log").open("w") as log:
            try:
                for args in [
                    ["uvicorn", "netsentry.main:app", "--port", str(port), "--no-access-log"],
                    ["netsentry.worker"],
                ]:
                    services.append(
                        subprocess.Popen([sys.executable, "-m", *args], env=env, stdout=log, stderr=log)
                    )
                with httpx.Client(
                    base_url=f"http://127.0.0.1:{port}",
                    timeout=10,
                    trust_env=False,
                    headers={"X-NetSentry-Request": "1"},
                ) as http:
                    for _ in range(100):
                        try:
                            if http.get("/api/health").json().get("worker") == "online":
                                break
                        except httpx.TransportError:
                            pass
                        time.sleep(0.1)
                    http.post(
                        "/api/login", json={"username": "loadtest", "password": password}
                    ).raise_for_status()
                    t = time.perf_counter()
                    r = http.post(
                        "/api/captures?name=load.pcap",
                        content=capture.read_bytes(),
                        headers={"Content-Type": "application/octet-stream"},
                    )
                    r.raise_for_status()
                    latency = []
                    while time.perf_counter() - t < 270:
                        start = time.perf_counter()
                        http.get("/api/overview").raise_for_status()
                        latency.append((time.perf_counter() - start) * 1000)
                        state = http.get("/api/captures").json()[0]
                        if state["status"] == "complete":
                            assert state["stats"]["parsed"] == frames
                            break
                        if state["status"] == "failed":
                            raise RuntimeError(state["error"])
                        time.sleep(0.1)
                    else:
                        raise TimeoutError("Worker did not finish")
                    print(
                        json.dumps(
                            {
                                "frames": frames,
                                "elapsed_seconds": round(time.perf_counter() - t, 3),
                                "overview_requests": len(latency),
                                "median_ms": round(statistics.median(latency), 2),
                                "p95_ms": round(sorted(latency)[int(0.95 * (len(latency) - 1))], 2),
                                "max_ms": round(max(latency), 2),
                            }
                        )
                    )
            finally:
                for proc in services:
                    proc.terminate()
                for proc in services:
                    proc.wait(timeout=10)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--frames", type=int, default=25200)
    check(ap.parse_args().frames)
