"""Generate a labeled, offline-only capture of synthetic documentation-address traffic."""

import argparse
from pathlib import Path
from scapy.all import DNS, DNSQR, Ether, ICMP, IP, Raw, TCP, UDP, PcapWriter


def build(path, repeats=1):
    ethernet = Ether(src="02:00:00:00:00:10", dst="02:00:00:00:00:20")

    def ip(src, dst):
        return ethernet / IP(src=f"192.0.2.{src}", dst=f"192.0.2.{dst}")

    with PcapWriter(str(path), sync=False) as writer:
        base = 1735732800
        for block in range(repeats):
            for minute in range(12):
                packets = [
                    ip(10, 53) / UDP(sport=53000, dport=53) / DNS(rd=1, qd=DNSQR(qname="service.example.")),
                    ip(10, 20) / TCP(sport=45000, dport=80, flags="PA") / Raw(b"GET / HTTP/1.1\r\n\r\n"),
                    ip(30, 20) / ICMP(),
                ]
                for i in range(3 + (minute * 7) % 13):
                    packets.append(ip(10, 20) / TCP(sport=44000 + i, dport=443, flags="S"))
                if minute in (6, 10):
                    packets.extend(
                        ip(40, 20) / TCP(sport=49000, dport=8000 + i, flags="S") for i in range(45)
                    )
                    packets.extend(ip(20, 40) / TCP(sport=8000 + i, dport=49000, flags="R") for i in range(9))
                for offset, packet in enumerate(packets):
                    packet.time = base + (block * 12 + minute) * 60 + offset / 1000
                    writer.write(packet)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--repeats", type=int, default=1)
    args = parser.parse_args()
    if not 1 <= args.repeats <= 10000:
        parser.error("repeats must be between 1 and 10000")
    build(args.output, args.repeats)
