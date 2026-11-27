"""Offline classic PCAP decoding. No socket or packet transmission calls."""

import ipaddress
import struct
import time
from pathlib import Path
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from scapy.layers.dns import DNS
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrDestOpt, IPv6ExtHdrHopByHop, IPv6ExtHdrRouting
from scapy.layers.l2 import Dot1Q, Ether
from .config import MAX_BYTES, MAX_PACKETS
from .rules import Window

HEADER_LIMIT = 256

MAGIC = {
    bytes.fromhex(key): val
    for key, val in {
        "d4c3b2a1": ("<", 10**6),
        "a1b2c3d4": (">", 10**6),
        "4d3cb2a1": ("<", 10**9),
        "a1b23c4d": (">", 10**9),
    }.items()
}


class CaptureError(ValueError):
    pass


def header(data):
    if len(data) != 24 or data[:4] not in MAGIC:
        raise CaptureError("Expected a classic PCAP global header.")
    endian, ticks = MAGIC[data[:4]]
    major, minor, _, _, snap, link = struct.unpack(endian + "HHIIII", data[4:])
    if (major, minor) != (2, 4) or not 1 <= snap <= 262144 or link not in {1, 101, 228, 229}:
        raise CaptureError("Unsupported PCAP version, snapshot length or link type.")
    return endian, ticks, snap, link


@dataclass
class Result:
    headers: list = field(default_factory=list)
    devices: dict = field(default_factory=dict)
    flows: dict = field(default_factory=dict)
    windows: dict = field(default_factory=lambda: defaultdict(Window))
    application_metadata: Counter = field(default_factory=Counter)
    protocols: Counter = field(default_factory=Counter)
    trend: Counter = field(default_factory=Counter)
    frames: int = 0
    parsed: int = 0
    malformed: int = 0
    unsupported: int = 0
    truncated: int = 0
    bytes_seen: int = 0

    def stats(self):
        return dict(
            frames=self.frames,
            parsed=self.parsed,
            malformed=self.malformed,
            unsupported=self.unsupported,
            truncated=self.truncated,
            bytes=self.bytes_seen,
            protocols=dict(self.protocols),
            application_metadata=dict(self.application_metadata),
            trend=sorted(self.trend.items()),
            flows=len(self.flows),
            devices=len(self.devices),
        )


def classify(data, link, truncated=False):
    if link == 1:
        eth = Ether(data)
        expected_type = eth.type
        layer = eth.payload
        while isinstance(layer, Dot1Q):
            expected_type = layer.type
            layer = layer.payload
        if expected_type in {0x0800, 0x86DD} and not isinstance(layer, (IP, IPv6)):
            raise ValueError("Incomplete IP header")
        macs = (eth.src, eth.dst)
    else:
        version = data[0] >> 4
        if version not in {4, 6} or (link == 228 and version != 4) or (link == 229 and version != 6):
            return None
        layer = (IP if version == 4 else IPv6)(data)
        macs = (None, None)
    if not isinstance(layer, (IP, IPv6)):
        return None
    if isinstance(layer, IP) and (layer.ihl < 5 or layer.len < layer.ihl * 4):
        raise ValueError("Invalid IP header length")
    if layer.version != (4 if isinstance(layer, IP) else 6):
        raise ValueError("Invalid IP version")
    if isinstance(layer, IP) and (
        layer.ihl * 4 > len(layer.original) or (not truncated and layer.len > len(layer.original))
    ):
        raise ValueError("Incomplete IP datagram")
    if isinstance(layer, IPv6) and not truncated and layer.plen + 40 > len(layer.original):
        raise ValueError("Incomplete IPv6 datagram")
    src, dst = str(ipaddress.ip_address(layer.src)), str(ipaddress.ip_address(layer.dst))
    trans = layer.payload
    while isinstance(trans, (IPv6ExtHdrDestOpt, IPv6ExtHdrHopByHop, IPv6ExtHdrRouting)):
        trans = trans.payload
    protocol = "IPv4" if isinstance(layer, IP) else "IPv6"
    flags = ""
    observation = None
    sport = dport = 0
    syn = rst = long_query = False
    if isinstance(trans, (TCP, UDP)):
        sport, dport = int(trans.sport), int(trans.dport)
        protocol = "TCP" if isinstance(trans, TCP) else "UDP"
        if isinstance(trans, TCP):
            if not trans.dataofs or trans.dataofs < 5 or trans.dataofs * 4 > len(trans.original):
                raise ValueError("Invalid TCP header length")
            flags = str(trans.flags)
            syn = bool(trans.flags.S and not trans.flags.A)
            rst = bool(trans.flags.R)
            # Record HTTP only when plaintext framing supports classification.
            if {sport, dport} & {80, 8080}:
                prefix = trans.payload.original[:24].split(b" ")
                if len(prefix) >= 2 and prefix[0] in {
                    b"GET",
                    b"POST",
                    b"HEAD",
                    b"PUT",
                    b"DELETE",
                    b"OPTIONS",
                    b"PATCH",
                    b"CONNECT",
                    b"TRACE",
                }:
                    protocol = "HTTP"
                    observation = "HTTP " + prefix[0].decode("ascii")
                elif (
                    len(prefix) >= 2
                    and prefix[0] in {b"HTTP/1.0", b"HTTP/1.1"}
                    and prefix[1][:3].isdigit()
                    and len(prefix[1][:3]) == 3
                ):
                    protocol = "HTTP"
                    observation = "HTTP status " + prefix[1][:3].decode("ascii")
        elif trans.len < 8:
            raise ValueError("Invalid UDP length")
        if 53 in (sport, dport) and isinstance(trans.payload, DNS):
            protocol = "DNS"
            dns = trans.payload
            if not dns.qr and dns.qd:
                observation = f"DNS question type {int(dns.qd[0].qtype)}"
                long_query = any(len(part) >= 45 for part in bytes(dns.qd[0].qname).split(b"."))
    elif isinstance(trans, ICMP) or trans.__class__.__name__.startswith("ICMPv6"):
        protocol = "ICMP"
    return src, dst, macs, sport, dport, protocol, syn, rst, long_query, observation, flags


def parse(path):
    if Path(path).stat().st_size > MAX_BYTES:
        raise CaptureError("Capture exceeds 16 MiB.")
    deadline = time.monotonic() + 240
    result = Result()
    with open(path, "rb") as stream:
        endian, ticks, snap, link = header(stream.read(24))
        record = struct.Struct(endian + "IIII")
        while raw := stream.read(16):
            if result.frames % 128 == 0 and time.monotonic() > deadline:
                raise CaptureError("Analysis exceeded the four-minute time budget.")
            if len(raw) != 16:
                raise CaptureError("Incomplete record header.")
            seconds, fraction, captured, wire = record.unpack(raw)
            if captured > snap or wire < captured or fraction >= ticks:
                raise CaptureError("Invalid record lengths or timestamp.")
            if result.frames >= MAX_PACKETS:
                raise CaptureError(f"Capture exceeds the {MAX_PACKETS:,}-frame limit.")
            data = stream.read(captured)
            if len(data) != captured:
                raise CaptureError("Incomplete packet record.")
            result.frames += 1
            result.truncated += int(captured < wire)
            try:
                if not data or (link == 1 and len(data) < 14):
                    raise ValueError("Incomplete frame")
                item = classify(data, link, captured < wire)
            except (
                ValueError,
                IndexError,
                TypeError,
                AttributeError,
                struct.error,
                OverflowError,
                RecursionError,
            ):
                result.malformed += 1
                continue
            if item is None:
                result.unsupported += 1
                continue
            src, dst, macs, sport, dport, protocol, syn, rst, long_query, observation, flags = item
            if observation:
                result.application_metadata[observation] += 1
            when = seconds + fraction / ticks
            if len(result.headers) < HEADER_LIMIT:
                ports_present = protocol in {"TCP", "UDP", "HTTP", "DNS"}
                result.headers.append(
                    dict(
                        frame=result.frames,
                        timestamp=when,
                        src=src,
                        dst=dst,
                        sport=sport if ports_present else None,
                        dport=dport if ports_present else None,
                        protocol=protocol,
                        flags=flags,
                        captured=captured,
                        wire=wire,
                        detail=observation,
                    )
                )
            minute = seconds // 60 * 60
            result.parsed += 1
            result.bytes_seen += captured
            result.protocols[protocol] += 1
            result.trend[minute] += 1
            for ip, mac in dict(zip((src, dst), macs)).items():
                observation = result.devices.setdefault(
                    ip, dict(ip=ip, mac=mac, first_seen=when, last_seen=when, packets=0)
                )
                observation["first_seen"] = min(observation["first_seen"], when)
                observation["last_seen"] = max(observation["last_seen"], when)
                observation["packets"] += 1
            flow = result.flows.setdefault(
                (src, dst, sport, dport, protocol),
                dict(
                    src=src,
                    dst=dst,
                    sport=sport,
                    dport=dport,
                    protocol=protocol,
                    packets=0,
                    byte_count=0,
                    syns=0,
                    resets=0,
                    first_seen=when,
                    last_seen=when,
                ),
            )
            flow["packets"] += 1
            flow["byte_count"] += captured
            flow["syns"] += int(syn)
            flow["resets"] += int(rst)
            flow["first_seen"] = min(flow["first_seen"], when)
            flow["last_seen"] = max(flow["last_seen"], when)
            w = result.windows[minute, src]
            w.packets += 1
            w.volume += captured
            w.protocols[protocol] += 1
            w.syns += int(syn)
            w.long_dns += int(long_query)
            if syn:
                w.ports[dst].add(dport)
            if rst:
                w.resets[dst] += 1
            if max(len(result.windows), len(result.flows), len(result.devices)) > 20000:
                raise CaptureError("Capture exceeds the 20,000-entry analysis cardinality limit.")
    return result
