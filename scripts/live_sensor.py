"""Browser-controlled passive sensor. Run as a module from the repository root."""

import argparse
import hashlib
from pathlib import Path
import tempfile
from filelock import FileLock, Timeout
import getpass
import ipaddress
import os
import platform
import socket
import threading
import time
from urllib.parse import urlsplit

import httpx
import psutil


def interfaces():
    from scapy.all import conf

    stats = psutil.net_if_stats()
    rows = []
    for i in conf.ifaces.values():
        if len(rows) == 24:
            break
        name = str(i.name)
        addresses = []
        for group in i.ips.values():
            for raw in group:
                try:
                    addresses.append(str(ipaddress.ip_address(raw.split("%")[0])))
                except ValueError:
                    continue
        key = str(i.network_name)
        if not key or len(key) > 192:
            continue
        stat = stats.get(name)
        rows.append(
            {
                "id": key,
                "name": str(i.description or name)[:160],
                "mac": str(i.mac or "")[:32],
                "up": stat.isup if stat else bool(i.is_valid()),
                "addresses": addresses[:20],
            }
        )
    return rows, bool(conf.use_pcap or os.name != "nt")


def metadata(pkt, network):
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.inet6 import IPv6
    from scapy.layers.l2 import ARP, Ether
    from scapy.layers.dhcp import DHCP
    from scapy.layers.dns import DNS

    layer = pkt
    while not isinstance(layer, (IP, IPv6, ARP)):
        if not layer.payload:
            return None
        layer = layer.payload
    if isinstance(layer, ARP):
        src, dst, proto, transport = layer.psrc, layer.pdst, "ARP", None
    else:
        src, dst, transport = layer.src, layer.dst, layer.payload
        n = layer.proto if isinstance(layer, IP) else layer.nh
        proto = {6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPV6"}.get(n, str(n))
    if ipaddress.ip_address(src) not in network and ipaddress.ip_address(dst) not in network:
        return None
    ports = isinstance(transport, (TCP, UDP))
    domain_length = None
    app = ""
    if ports and isinstance(transport.payload, DNS):
        app = "DNS"
        q = transport.payload.qd
        if q and q[0].qname:
            domain_length = min(63, max(map(len, q[0].qname.rstrip(b".").split(b"."))))
    elif ports and transport.haslayer(DHCP):
        app = "DHCP"
    elif isinstance(transport, TCP):
        prefix = getattr(transport.payload, "original", b"")[:8]
        if prefix.startswith((b"GET ", b"POST ", b"HEAD ", b"HTTP/1.")):
            app = "HTTP"
        elif len(prefix) >= 5 and prefix[0] in (20, 21, 22, 23) and prefix[1] == 3 and prefix[2] <= 4:
            app = "TLS"
    mac = {"src_mac": pkt.src, "dst_mac": pkt.dst} if isinstance(pkt, Ether) and pkt.src and pkt.dst else {}
    return {
        "first": float(pkt.time),
        "app": app,
        **mac,
        "src": src,
        "dst": dst,
        "sport": int(transport.sport) if ports else None,
        "dport": int(transport.dport) if ports else None,
        "protocol": proto,
        "packets": 1,
        "byte_count": int(getattr(pkt, "wirelen", None) or len(pkt)),
        "observed": float(pkt.time),
        "dns_label_length": domain_length,
    }


class Window:
    def __init__(self, config, network):
        self.config = config
        self.network = ipaddress.ip_network(network)
        self.rows = {}
        self.dropped = self.seen = self.errors = 0
        self.lock = threading.Lock()

    def observe(self, pkt):
        try:
            row = metadata(pkt, self.network)
            if row is None:
                return
            with self.lock:
                self.seen += 1
                if (self.seen - 1) % self.config["sample"]:
                    return
                key = tuple(row[k] for k in ("src", "dst", "sport", "dport", "protocol", "app"))
                prev = self.rows.get(key)
                if prev:
                    prev["first"] = min(prev["first"], row["first"])
                    prev["observed"] = max(row["observed"], prev["observed"])
                    prev["byte_count"] += row["byte_count"]
                    prev["packets"] += 1
                    if row["dns_label_length"] is not None:
                        prev["dns_label_length"] = max(row["dns_label_length"], prev["dns_label_length"] or 0)
                elif len(self.rows) < self.config["buffer"]:
                    self.rows[key] = row
                else:
                    self.dropped += 1
        except (ValueError, TypeError, AttributeError, IndexError, OverflowError):
            with self.lock:
                self.errors += 1

    def drain(self):
        with self.lock:
            rows, dropped = list(self.rows.values()), self.dropped
            self.rows, self.dropped = {}, 0
            return rows, dropped


class Capture:
    def __init__(self):
        self.sniffer = self.window = self.key = None
        self.ready = threading.Event()
        self.interface_lock = None

    def start(self, session, network):
        from scapy.all import AsyncSniffer

        cfg = session["config"]
        self.key = session["id"]
        self.window = Window(cfg, network)
        self.ready.clear()
        filter_expr = {"all": None, "icmp": "icmp or icmp6", "tcp": "tcp", "udp": "udp"}[cfg["protocol"]]
        identity = hashlib.sha256(session["interface"].casefold().encode()).hexdigest()
        self.interface_lock = FileLock(
            Path(tempfile.gettempdir()) / ("netsentry-adapter-" + identity + ".lock"), timeout=0
        )
        self.interface_lock.acquire()
        self.sniffer = AsyncSniffer(
            iface=session["interface"],
            store=False,
            promisc=False,
            filter=filter_expr,
            prn=self.window.observe,
            started_callback=self.ready.set,
        )
        self.sniffer.start()
        if not self.ready.wait(3) or not self.sniffer.running:
            raise RuntimeError("capture failed")

    def stop(self):
        sniffer, self.sniffer = self.sniffer, None
        if sniffer and sniffer.running:
            try:
                sniffer.stop()
            except Exception:
                if sniffer.thread and sniffer.thread.is_alive():
                    raise
        if self.interface_lock:
            self.interface_lock.release()
            self.interface_lock = None


class AgentLink:
    def __init__(self):
        self.capture = Capture()
        self.pending = None

    def tick(self, client, health, auth=None):
        available = health["capture_available"]
        inventory = health["interfaces"]
        reply = client.post("api/sensor/live/poll", json=health, headers=auth)
        reply.raise_for_status()
        config = reply.json()
        row = config["session"]
        if row is None or row["id"] != self.capture.key:
            self.capture.stop()
            self.capture.window = self.capture.key = None
            if not row or (self.pending and self.pending[0] != row["id"]):
                self.pending = None
        if row:
            key = row["id"]
            # Retry precisely the last batch until the service confirms its sequence.
            if self.pending and self.pending[1]["sequence"] <= row["sequence"]:
                self.pending = None
            if not self.pending:
                state = row["state"]
                error = ""
                try:
                    if state in ("paused", "pausing", "stopping"):
                        self.capture.stop()
                        status = "stopped" if state == "stopping" else "paused"
                    else:
                        if not available or not any(
                            i["id"] == row["interface"] and i["up"] for i in inventory
                        ):
                            raise ValueError("interface unavailable")
                        if not self.capture.sniffer:
                            self.capture.start(row, config["network"])
                        if not self.capture.sniffer.running:
                            raise RuntimeError("capture failed")
                        status = "running"
                except Exception as exc:
                    self.capture.stop()
                    status = "error"
                    error = (
                        "interface busy"
                        if isinstance(exc, Timeout)
                        else "interface unavailable"
                        if isinstance(exc, ValueError)
                        else "capture failed"
                    )
                events, dropped = self.capture.window.drain() if self.capture.window else ([], 0)
                self.pending = (
                    key,
                    dict(
                        sequence=row["sequence"] + 1,
                        state=status,
                        events=events,
                        dropped=dropped,
                        error=error,
                    ),
                )
            sent = client.post(f"api/sensor/live/{key}/report", json=self.pending[1], headers=auth)
            sent.raise_for_status()
            self.pending = None


def health_status(inventory, available, started, link):
    return dict(
        hostname=socket.gethostname()[:128],
        os=platform.system(),
        version="2.1",
        interfaces=inventory,
        capture_available=available,
        uptime=int(time.monotonic() - started),
        processing_errors=link.capture.window.errors if link.capture.window else 0,
        rss_bytes=psutil.Process().memory_info().rss,
    )


def run(client, allowed=None):
    started = time.monotonic()
    last_discovery = -100
    link = AgentLink()
    try:
        while True:
            try:
                if time.monotonic() - last_discovery >= 30:
                    inventory, available = interfaces()
                    if allowed:
                        inventory = [i for i in inventory if i["id"] in allowed]
                    last_discovery = time.monotonic()
                link.tick(client, health_status(inventory, available, started, link))
                time.sleep(2)
            except httpx.HTTPStatusError as exc:
                link.capture.stop()
                if exc.response.status_code in (401, 403):
                    raise SystemExit("Sensor credential expired or revoked. Enroll again.")
                if exc.response.status_code in (404, 409, 422):
                    link.pending = None
                time.sleep(3)
            except httpx.TransportError:
                link.capture.stop()
                time.sleep(3)
    finally:
        link.capture.stop()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--url", default="http://127.0.0.1:8765")
    p.add_argument("--allow-interface", action="append")
    args = p.parse_args()
    u = urlsplit(args.url)
    if (
        u.username
        or u.password
        or u.query
        or u.fragment
        or u.path not in ("", "/")
        or not (u.scheme == "https" or u.scheme == "http" and u.hostname in ("127.0.0.1", "::1"))
    ):
        p.error("Use a trusted HTTPS origin or literal loopback.")
    secret = os.environ.get("NETSENTRY_SENSOR_TOKEN") or getpass.getpass("Sensor credential: ")
    with httpx.Client(
        base_url=args.url.rstrip("/") + "/",
        timeout=4,
        trust_env=False,
        follow_redirects=False,
        headers={"Authorization": "Bearer " + secret, "X-NetSentry-Request": "1"},
    ) as client:
        run(client, args.allow_interface)


if __name__ == "__main__":
    main()
