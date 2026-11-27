"""Exercise high-cardinality and file-size boundaries with offline bytes only."""

import json
import struct
import tempfile
import time
from pathlib import Path
from netsentry.config import MAX_BYTES
from netsentry.packets import CaptureError, parse


def run():
    fixture = Path("datasets/observatory.pcap").read_bytes()
    global_header = fixture[:24]
    seconds = 1735732800
    # Valid raw IPv4 + UDP without a payload, varying source ports.
    ip = bytes.fromhex("4500001c0000000040110000c0000201c0000202")
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "boundary.pcap"
        with path.open("wb") as f:
            f.write(global_header[:20] + struct.pack("<I", 101))
            for port in range(20001):
                packet = ip + struct.pack("!HHHH", port, 1234, 8, 0)
                f.write(struct.pack("<IIII", seconds, 0, len(packet), len(packet)) + packet)
        try:
            parse(path)
        except CaptureError as exc:
            assert "cardinality" in str(exc)
            print(json.dumps({"case": "20001 directional flows", "result": str(exc)}))
        else:
            raise AssertionError("Expected cardinality guard")
        # A supported Ethernet capture at exactly 16 MiB, with non-IP frames.
        # ARP is intentionally absent: the custom EtherType has a byte payload.
        remaining = MAX_BYTES - 24
        with path.open("wb") as f:
            f.write(global_header)
            while remaining:
                size = min(60000, remaining - 16)
                if 0 < remaining - size - 16 < 30:
                    size -= 30
                frame = bytes(12) + b"\x88\xb5" + bytes(size - 14)
                f.write(struct.pack("<IIII", seconds, 0, size, size) + frame)
                remaining -= size + 16
        assert path.stat().st_size == MAX_BYTES
        t = time.perf_counter()
        stats = parse(path).stats()
        assert stats["unsupported"] == stats["frames"] and stats["parsed"] == 0
        print(
            json.dumps(
                {
                    "case": "16 MiB accepted",
                    "frames": stats["frames"],
                    "bytes": MAX_BYTES,
                    "seconds": round(time.perf_counter() - t, 4),
                }
            )
        )


if __name__ == "__main__":
    run()
