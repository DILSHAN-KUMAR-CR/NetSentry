"""NetSentry Windows/Linux sensor. Live collection needs local AND server opt-in."""

import argparse
import ipaddress
import os
import time
import uuid
from urllib.parse import urlsplit
import httpx


def deliver(client, path, body, once):
    delay = 1
    while True:
        try:
            response = client.post(path, json=body)
            response.raise_for_status()
            return response
        except httpx.HTTPStatusError as exc:
            if once or exc.response.status_code not in (429, 500, 502, 503, 504):
                raise
        except httpx.TransportError:
            if once:
                raise
        # Preserve the current event IDs across retries. The server deduplicates
        # when a response was lost after the transaction committed.
        time.sleep(delay)
        delay = min(60, delay * 2)


def header_event(pkt, network):
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.inet6 import IPv6

    layer = pkt
    while not isinstance(layer, (IP, IPv6)):
        if not layer.payload:
            return None
        layer = layer.payload
    if not any(ipaddress.ip_address(value) in network for value in (layer.src, layer.dst)):
        return None
    transport = layer.payload
    has_ports = isinstance(transport, (TCP, UDP))
    return {
        "event_id": uuid.uuid4().hex,
        "observed": float(pkt.time),
        "src": layer.src,
        "dst": layer.dst,
        "protocol": str(layer.proto if isinstance(layer, IP) else layer.nh),
        "sport": int(transport.sport) if has_ports else None,
        "dport": int(transport.dport) if has_ports else None,
        "packets": 1,
        "byte_count": len(pkt),
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--url", required=True)
    p.add_argument("--once", action="store_true")
    p.add_argument("--interface", help="Authorized local interface for optional live header collection")
    args = p.parse_args()
    u = urlsplit(args.url)
    if u.scheme != "https" and not (u.scheme == "http" and u.hostname in ("127.0.0.1", "::1")):
        p.error("Use HTTPS or literal loopback.")
    if u.username or u.password or u.query or u.fragment:
        p.error("Use the trusted service origin.")
    secret = os.environ.get("NETSENTRY_SENSOR_TOKEN")
    if not secret:
        p.error("Set NETSENTRY_SENSOR_TOKEN locally.")
    with httpx.Client(
        base_url=args.url.rstrip("/") + "/",
        headers={"Authorization": "Bearer " + secret, "X-NetSentry-Request": "1"},
        timeout=12,
        follow_redirects=False,
    ) as client:
        while True:
            result = deliver(client, "api/sensor/heartbeat", {"version": "1.0"}, args.once)
            config = result.json()
            if args.interface and config["live"] and config["interface"] == args.interface:
                from scapy.all import sniff

                network = ipaddress.ip_network(config["network"])
                events = []

                def observe(pkt):
                    event = header_event(pkt, network)
                    if event is not None:
                        events.append(event)

                sniff(iface=args.interface, prn=observe, store=False, count=32, timeout=10, promisc=False)
                if events:
                    deliver(client, "api/sensor/telemetry", {"events": events}, args.once)
            if args.once:
                return
            time.sleep(20)


if __name__ == "__main__":
    main()
