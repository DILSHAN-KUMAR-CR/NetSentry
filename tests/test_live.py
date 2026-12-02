import ipaddress
import time
import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether, ARP
from scapy.packet import Raw

from netsentry.main import app
from netsentry.models import SensorAgent, LiveSession
from netsentry.db import Session
from scripts.live_sensor import Window, metadata

STATUS = dict(
    hostname="fixture",
    os="Windows",
    version="2",
    uptime=10,
    rss_bytes=1234,
    capture_available=True,
    interfaces=[dict(id="local-adapter", name="Wi-Fi fixture", mac="", addresses=["192.0.2.4"], up=True)],
)
START = dict(interface="local-adapter", duration=60)
FLOW = dict(
    src="192.0.2.4", dst="198.51.100.2", protocol="TCP", sport=3211, dport=443, packets=3, byte_count=2000
)


@pytest.fixture
def online(signed):
    server = signed
    asset = server.post("/api/assets", json={"name": "Fixture", "network": "192.0.2.0/24"}).json()["id"]
    sensor = server.post("/api/sensors", json={"name": "Fixture sensor", "asset_id": asset}).json()
    with TestClient(app, headers={"X-NetSentry-Request": "1"}) as agent:
        h = {"Authorization": "Bearer " + sensor["token"]}
        assert agent.post("/api/sensor/live/poll", json=STATUS, headers=h).status_code == 401
        reply = agent.post("/api/sensor/exchange", json={}, headers=h)
        reply.raise_for_status()
        assert agent.post("/api/sensor/exchange", json={}, headers=h).status_code == 401
        agent.headers["Authorization"] = "Bearer " + reply.json()["token"]
        agent.post("/api/sensor/live/poll", json=STATUS).raise_for_status()
        yield server, agent, sensor["id"]


def test_lifecycle_and_signals(online):
    c, agent, sid = online
    start = dict(START, sensor_id=sid)
    assert c.post("/api/live/sessions", json=dict(start, interface="unseen")).status_code == 422
    r = c.post("/api/live/sessions", json=start)
    r.raise_for_status()
    key = r.json()["id"]
    assert c.post("/api/live/sessions", json=start).status_code == 409
    path = f"/api/live/sessions/{key}"
    endpoint = f"/api/sensor/live/{key}/report"
    batch = dict(sequence=1, state="running", events=[dict(FLOW, observed=time.time(), byte_count=2**20)])
    assert agent.post(endpoint, json={**batch, "sequence": 7}).status_code == 409
    assert (
        agent.post(
            endpoint, json={**batch, "events": [dict(batch["events"][0], src="203.0.113.7")]}
        ).status_code
        == 422
    )
    agent.post(endpoint, json=batch).raise_for_status()
    assert agent.post(endpoint, json=batch).json()["accepted"] == 0
    data = c.get(path).json()
    assert data["session"]["packets"] == 3 and data["active_flows"] == 1 and data["device_count"] == 2
    assert data["signals"][0]["rule"] == "high_volume"
    assert (
        c.post(
            "/api/signals/" + str(data["signals"][0]["id"]) + "/incident", json={"title": "review fixture"}
        ).status_code
        == 201
    )
    c.post(path + "/pause", json={}).raise_for_status()
    agent.post(endpoint, json=dict(sequence=2, state="paused")).raise_for_status()
    assert c.get(path).json()["session"]["state"] == "paused"
    c.post(path + "/resume", json={}).raise_for_status()
    agent.post(endpoint, json=dict(sequence=3, state="running")).raise_for_status()
    c.post(path + "/stop", json={}).raise_for_status()
    agent.post(endpoint, json=dict(sequence=4, state="stopped")).raise_for_status()
    assert c.post(path + "/export", json={}).json()["session"]["ended"]
    assert agent.post(endpoint, json=dict(batch, sequence=5)).status_code == 409
    assert c.get("/api/live/sessions").json()[0]["state"] == "stopped"


def test_stream_and_boundaries(online):
    c, agent, sid = online
    key = c.post("/api/live/sessions", json=dict(START, sensor_id=sid)).json()["id"]
    path = f"/api/live/stream/{key}?workspace_id=1"
    with c.websocket_connect(path, headers={"Origin": "http://testserver"}) as ws:
        assert ws.receive_json()["session"]["sensor_id"] == sid
    for origin in ("", "https://elsewhere.invalid"):
        with pytest.raises(WebSocketDisconnect), c.websocket_connect(path, headers={"Origin": origin}):
            pass
    with (
        pytest.raises(WebSocketDisconnect),
        agent.websocket_connect(path, headers={"Origin": "http://testserver"}),
    ):
        pass
    other = c.post("/api/workspaces", json={"name": "isolated"}).json()["id"]
    q = f"?workspace_id={other}"
    assert c.get("/api/live/sensors" + q).json() == []
    for action in ("stop", "export"):
        assert c.post(f"/api/live/sessions/{key}/{action}" + q, json={}).status_code == 404
    assert c.get(f"/api/live/sessions/{key}" + q).status_code == 404
    with (
        pytest.raises(WebSocketDisconnect),
        c.websocket_connect(f"/api/live/stream/{key}" + q, headers={"Origin": "http://testserver"}),
    ):
        pass
    c.patch("/api/workspace/members/analyst?workspace_id=1", json={"role": "viewer"}).raise_for_status()
    c.post("/api/logout", json={})
    c.post("/api/login", json={"username": "analyst", "password": "test-password-local"})
    for action in ("stop", "export"):
        assert c.post(f"/api/live/sessions/{key}/{action}", json={}).status_code == 403


def test_disconnect_and_revocation(online):
    c, agent, sid = online
    key = c.post("/api/live/sessions", json=dict(START, sensor_id=sid)).json()["id"]
    with Session() as db:
        db.get(LiveSession, key).created = time.time() - 100
        db.get(SensorAgent, sid).heartbeat = time.time() - 100
        db.commit()
    assert c.get(f"/api/live/sessions/{key}").json()["session"]["state"] == "interrupted"
    assert agent.post("/api/sensor/live/poll", json=STATUS).json()["session"] is None
    c.post(f"/api/sensors/{sid}/revoke", json={}).raise_for_status()
    assert agent.post("/api/sensor/live/poll", json=STATUS).status_code == 401


def test_outer_headers_buffer_sampling_and_missing_metadata():
    scope = ipaddress.ip_network("192.0.2.0/24")
    pkt = Ether() / IP(src="192.0.2.4", dst="198.51.100.2") / TCP(dport=443) / Raw(b"private")
    win = Window(dict(sample=1, buffer=1), scope)
    win.observe(pkt)
    win.observe(pkt)
    win.observe(IP(src="192.0.2.5", dst="192.0.2.7") / UDP())
    rows, dropped = win.drain()
    assert dropped == 1 and rows[0]["packets"] == 2 and "private" not in str(rows)
    assert metadata(IPv6(src="2001:db8::1", dst="2001:db8::2") / pkt[IP], scope) is None
    assert metadata(ARP(psrc="192.0.2.4", pdst="192.0.2.5"), scope)["protocol"] == "ARP"
