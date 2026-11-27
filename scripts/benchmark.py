"""Offline parser benchmark. Each input runs in a fresh process, with sampled peak RSS."""

import argparse
import json
import os
import statistics
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
import psutil


def generate(path, frames):
    fixture = Path("datasets/observatory.pcap").read_bytes()
    records = []
    pos = 24
    while pos < len(fixture):
        ts, frac, n, wire = struct.unpack_from("<IIII", fixture, pos)
        records.append((ts, frac, fixture[pos + 16 : pos + 16 + n], wire))
        pos += 16 + n
    with path.open("wb") as f:
        f.write(fixture[:24])
        for i in range(frames):
            ts, frac, body, wire = records[i % len(records)]
            f.write(struct.pack("<IIII", ts + 720 * (i // len(records)), frac, len(body), wire))
            f.write(body)


def trial(path):
    cmd = [sys.executable, __file__, "--child", str(path)]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True, env={**os.environ, "PYTHONPATH": "backend"})
    proc = psutil.Process(p.pid)
    peak = 0
    while p.poll() is None:
        try:
            peak = max(peak, proc.memory_info().rss)
        except psutil.NoSuchProcess:
            break
        time.sleep(0.02)
    out = p.communicate()[0]
    if p.returncode:
        raise RuntimeError("Benchmark child failed")
    return {**json.loads(out), "peak_rss_mib": round(peak / 2**20, 2)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--child")
    ap.add_argument("--sizes", nargs="+", type=int, default=[252, 2520, 25200, 100000])
    ap.add_argument("--trials", type=int, default=3)
    args = ap.parse_args()
    if args.child:
        from netsentry.packets import parse
        from netsentry.rules import RULES, detect

        t = time.perf_counter()
        r = parse(args.child)
        alerts = detect(r.windows, {k: (v.threshold, True) for k, v in RULES.items()})
        print(
            json.dumps(
                {"seconds": round(time.perf_counter() - t, 4), "alerts": len(alerts), "decoded": r.parsed}
            )
        )
        return
    with tempfile.TemporaryDirectory() as d:
        for n in args.sizes:
            path = Path(d) / "benchmark.pcap"
            generate(path, n)
            trials = [trial(path) for _ in range(args.trials)]
            if any(t["decoded"] != n for t in trials):
                raise RuntimeError("Frame accounting mismatch")
            print(
                json.dumps(
                    {
                        "frames": n,
                        "file_bytes": path.stat().st_size,
                        "trials": trials,
                        "median_seconds": statistics.median(t["seconds"] for t in trials),
                    }
                ),
                flush=True,
            )


if __name__ == "__main__":
    main()
