import struct
import pytest
from scapy.all import Ether, Dot1Q, IP, IPv6, UDP, TCP, Raw, DNS, DNSQR
from netsentry.packets import CaptureError, classify, parse
from netsentry.rules import RULES, Window, detect


def write(tmp, data, link=1, endian="<", ns=False):
    magic = 0xA1B23C4D if ns else 0xA1B2C3D4
    header = struct.pack(endian + "IHHIIII", magic, 2, 4, 0, 0, 65535, link)
    path = tmp / "case.pcap"
    path.write_bytes(
        header + b"".join(struct.pack(endian + "IIII", t, 0, len(b), len(b)) + b for t, b in data)
    )
    return path


@pytest.mark.parametrize("endian", ["<", ">"])
@pytest.mark.parametrize("ns", [False, True])
def test_endian_time_vlan_and_out_of_order(tmp_path, endian, ns):
    p = bytes(
        Ether() / Dot1Q(vlan=7) / IP(src="192.0.2.1", dst="192.0.2.2") / TCP(sport=200, dport=80, flags="S")
    )
    result = parse(write(tmp_path, [(240, p), (180, p)], endian=endian, ns=ns))
    f = next(iter(result.flows.values()))
    assert (f["first_seen"], f["last_seen"], f["syns"], f["protocol"]) == (180, 240, 2, "TCP")
    assert len(result.devices) == 2


def test_ipv6_dns_and_privacy(tmp_path):
    b = bytes(
        IPv6(src="2001:db8::1", dst="2001:db8::2")
        / UDP(sport=5555, dport=53)
        / DNS(qd=DNSQR(qname=b"x" * 48 + b".example"))
    )
    r = parse(write(tmp_path, [(61, b)], link=101))
    assert r.protocols == {"DNS": 1}
    assert r.windows[60, "2001:db8::1"].long_dns == 1
    assert "example" not in str(r.flows)


def test_http_requires_evidence():
    base = Ether() / IP(src="192.0.2.1", dst="192.0.2.2") / TCP(dport=80, flags="A")
    assert classify(bytes(base / Raw(b"opaque")), 1)[5] == "TCP"
    assert classify(bytes(base / Raw(b"HTTP/1.1 200 OK\r\n")), 1)[5] == "HTTP"


@pytest.mark.parametrize("bad", [b"", b"wrong", bytes.fromhex("0a0d0d0a") + b"x" * 20])
def test_bad_header(tmp_path, bad):
    p = tmp_path / "bad"
    p.write_bytes(bad)
    with pytest.raises(CaptureError):
        parse(p)


def test_record_integrity_and_malformed_frames(tmp_path):
    p = write(tmp_path, [(11, b"x")])
    r = parse(p)
    assert r.frames == r.malformed == 1
    p.write_bytes(p.read_bytes()[:-1])
    with pytest.raises(CaptureError, match="Incomplete"):
        parse(p)


def test_frame_limit(tmp_path, monkeypatch):
    monkeypatch.setattr("netsentry.packets.MAX_PACKETS", 2)
    with pytest.raises(CaptureError, match="frame limit"):
        parse(write(tmp_path, [(1, b"x")] * 3))


@pytest.mark.parametrize("key", list(RULES))
def test_rule_at_boundary_and_disabled(key):
    w = Window(packets=20, volume=100, syns=12, long_dns=4)
    w.protocols["ICMP"] = 14
    w.ports["host"] = {10, 11, 12}
    w.resets["host"] = 8
    windows = {(180, "peer"): w, **{(m, "peer"): Window(syns=3) for m in [0, 60, 120]}}
    value = {
        "port_fanout": 3,
        "syn_burst": 12,
        "frequency": 4,
        "byte_volume": 100,
        "protocol_mix": 70,
        "resets": 8,
        "dns_labels": 4,
    }[key]
    settings = {k: (value, k == key) for k in RULES}
    hits = detect(windows, settings)
    assert len(hits) == 1 and hits[0]["evidence"]["observed"] == value
    settings[key] = (value + 1, True)
    assert not detect(windows, settings)
    settings[key] = (value, False)
    assert not detect(windows, settings)


def test_normal_dns_does_not_alert(tmp_path):
    p = bytes(
        Ether() / IP(src="192.0.2.1", dst="192.0.2.2") / UDP(dport=53) / DNS(qd=DNSQR(qname="web.example"))
    )
    r = parse(write(tmp_path, [(60, p)]))
    assert not detect(r.windows, {k: (v.threshold, True) for k, v in RULES.items()})
