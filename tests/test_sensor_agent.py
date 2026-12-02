import ipaddress
import httpx
import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6
from scapy.packet import Raw
from scripts.sensor_agent import deliver, header_event


def test_scope_applies_to_outer_headers_before_transmission():
    scope = ipaddress.ip_network("192.0.2.0/24")

    def packet(src):
        return IP(src=src, dst="198.51.100.2") / TCP(dport=443) / Raw(b"discard")

    event = header_event(packet("192.0.2.8"), scope)
    assert event["protocol"] == "6" and event["dport"] == 443 and "discard" not in str(event)
    assert header_event(packet("203.0.113.5"), scope) is None
    outer = IPv6(src="2001:db8::1", dst="2001:db8::2") / packet("192.0.2.8")
    assert header_event(outer, scope) is None


def test_retries_preserve_batch_and_stop_for_revoked_token(monkeypatch):
    seen = []

    def handler(request):
        seen.append(request.content)
        return httpx.Response(503 if len(seen) == 1 else 401)

    delays = []
    monkeypatch.setattr("scripts.sensor_agent.time.sleep", delays.append)
    with httpx.Client(transport=httpx.MockTransport(handler), base_url="https://example.invalid") as client:
        with pytest.raises(httpx.HTTPStatusError) as denied:
            deliver(client, "/telemetry", {"events": [{"id": "fixture"}]}, False)
    assert denied.value.response.status_code == 401 and seen[0] == seen[1] and delays == [1]
