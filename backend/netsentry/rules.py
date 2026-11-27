"""Evidence is evaluated per capture, in fixed UTC minute windows."""

from collections import Counter, defaultdict
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Definition:
    title: str
    threshold: int
    unit: str
    severity: str
    advice: str


RULES = {
    "port_fanout": Definition(
        "Destination port fan-out",
        12,
        "distinct SYN destination ports per peer",
        "high",
        "Compare the destination ports with approved inventory or service checks.",
    ),
    "syn_burst": Definition(
        "Connection attempt burst",
        40,
        "initial SYN packets per source",
        "medium",
        "Compare connection attempts with endpoint and service logs.",
    ),
    "frequency": Definition(
        "Connection frequency shift",
        4,
        "times the preceding three-minute mean",
        "medium",
        "Compare this interval with application schedules and the preceding three complete windows.",
    ),
    "byte_volume": Definition(
        "Elevated traffic volume",
        1048576,
        "IP frame bytes per source",
        "medium",
        "Identify the transfer owner and check for expected backups or updates.",
    ),
    "protocol_mix": Definition(
        "ICMP-heavy traffic mix",
        70,
        "percent ICMP (minimum 20 packets)",
        "low",
        "Review diagnostic activity and compare the host's usual traffic mix.",
    ),
    "resets": Definition(
        "Repeated TCP resets",
        8,
        "resets returned per peer pair",
        "medium",
        "Inspect both endpoints and service availability. A reset alone does not establish a failed login.",
    ),
    "dns_labels": Definition(
        "Long DNS question labels",
        6,
        "questions with a label of at least 45 bytes",
        "low",
        "Review resolver logs and the requesting application. Long labels can occur in legitimate services.",
    ),
}


@dataclass
class Window:
    packets: int = 0
    volume: int = 0
    syns: int = 0
    long_dns: int = 0
    protocols: Counter = field(default_factory=Counter)
    ports: dict = field(default_factory=lambda: defaultdict(set))
    resets: Counter = field(default_factory=Counter)


def detect(windows, settings):
    hits = []

    def check(key, value, subject, minute, extra=None):
        threshold, enabled = settings[key]
        rule = RULES[key]
        if not enabled or value < threshold:
            return
        evidence = {
            "observed": round(value, 2),
            "threshold": threshold,
            "measure": rule.unit,
            "window_start": minute,
            "window_seconds": 60,
            **(extra or {}),
        }
        hits.append(
            dict(
                rule=key,
                subject=subject,
                timestamp=minute,
                severity=rule.severity,
                confidence="moderate" if key in {"port_fanout", "syn_burst", "resets"} else "low",
                summary=f"{rule.title} reached the configured threshold.",
                evidence=evidence,
                recommendation=rule.advice,
                status="open",
            )
        )

    for (minute, src), w in sorted(windows.items()):
        check("syn_burst", w.syns, src, minute)
        check("byte_volume", w.volume, src, minute)
        check("dns_labels", w.long_dns, src, minute)
        if w.packets >= 20:
            check(
                "protocol_mix",
                100 * w.protocols["ICMP"] / w.packets,
                src,
                minute,
                {"total_packets": w.packets},
            )
        previous = [windows.get((minute - 60 * i, src)) for i in range(1, 4)]
        if all(previous) and w.syns >= 10:
            mean = sum(v.syns for v in previous) / 3
            if mean >= 1:
                check(
                    "frequency",
                    w.syns / mean,
                    src,
                    minute,
                    {"baseline_syns": round(mean, 2), "current_syns": w.syns},
                )
        for dst, ports in w.ports.items():
            check("port_fanout", len(ports), src, minute, {"peer": dst, "ports": sorted(ports)[:32]})
        for peer, count in w.resets.items():
            check("resets", count, src, minute, {"peer": peer})
    return hits
