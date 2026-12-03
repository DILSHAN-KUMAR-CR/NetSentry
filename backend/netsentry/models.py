"""Relational record types. Timestamps are UTC Unix seconds."""

import time
from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Column,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    pass


def pk():
    return Column(Integer, primary_key=True)


def stamp():
    return Column(Float, nullable=False, default=time.time)


def label(length=120):
    return Column(String(length), nullable=False)


def capture_fk():
    return Column(ForeignKey("captures.id", ondelete="CASCADE"), nullable=False, index=True)


class Workspace(Base):
    __tablename__ = "workspaces"
    id = pk()
    name = label(100)


class Membership(Base):
    __tablename__ = "workspace_memberships"
    workspace_id = Column(ForeignKey("workspaces.id"), primary_key=True)
    user_id = Column(ForeignKey("users.id"), primary_key=True, index=True)
    role = Column(String(16), nullable=False)
    __table_args__ = (
        CheckConstraint(
            "role IN ('administrator','analyst','junior','auditor','viewer')", name="ck_workspace_member_role"
        ),
    )


class WorkspaceRule(Base):
    __tablename__ = "workspace_rules"
    workspace_id = Column(ForeignKey("workspaces.id"), primary_key=True)
    key = Column(ForeignKey("rules.key"), primary_key=True)
    enabled = Column(Boolean, nullable=False)
    threshold = Column(Integer, nullable=False)
    __table_args__ = (CheckConstraint("threshold > 0"),)


class Role(Base):
    __tablename__ = "roles"
    name = Column(String(16), primary_key=True)


class User(Base):
    __tablename__ = "users"
    id = pk()
    username = Column(String(64), unique=True, nullable=False)
    password_hash = label(256)
    role = Column(ForeignKey("roles.name"), nullable=False)


class SessionToken(Base):
    __tablename__ = "sessions"
    digest = Column(String(64), primary_key=True)
    user_id = Column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    expires = Column(Float, nullable=False, index=True)


class LoginAttempt(Base):
    __tablename__ = "login_attempts"
    id = pk()
    origin = label(64)
    at = stamp()
    __table_args__ = (Index("ix_attempt_origin_time", "origin", "at"),)


class Capture(Base):
    __tablename__ = "captures"
    id = pk()
    name = label(160)
    workspace_id = Column(ForeignKey("workspaces.id"), nullable=False, index=True)
    digest = label(64)
    file_key = label(40)
    size = Column(Integer, nullable=False)
    created = stamp()
    uploader = Column(ForeignKey("users.id"), nullable=False)
    status = label(16)
    stats = Column(JSON, nullable=False, default=dict)
    error = Column(String(220))
    __table_args__ = (
        UniqueConstraint("workspace_id", "digest", name="uq_workspace_capture_digest"),
        CheckConstraint("status IN ('queued','processing','complete','failed')"),
    )


class Device(Base):
    __tablename__ = "devices"
    id = pk()
    capture_id = capture_fk()
    ip = label(45)
    mac = Column(String(17))
    first_seen = stamp()
    last_seen = stamp()
    packets = Column(Integer, nullable=False)
    __table_args__ = (
        UniqueConstraint("capture_id", "ip"),
        Index("ix_devices_ip", "ip"),
    )


class Flow(Base):
    __tablename__ = "flows"
    id = pk()
    capture_id = capture_fk()
    src = label(45)
    dst = label(45)
    sport = Column(Integer, nullable=False)
    dport = Column(Integer, nullable=False)
    protocol = label(16)
    first_seen = stamp()
    last_seen = stamp()
    packets = Column(Integer, nullable=False)
    byte_count = Column(BigInteger, nullable=False)
    syns = Column(Integer, nullable=False)
    resets = Column(Integer, nullable=False)
    __table_args__ = (Index("ix_flow_endpoints", "src", "dst"),)


class Rule(Base):
    __tablename__ = "rules"
    key = Column(String(32), primary_key=True)
    threshold = Column(Integer, nullable=False)
    enabled = Column(Boolean, nullable=False, default=True)
    __table_args__ = (CheckConstraint("threshold > 0"),)


class Incident(Base):
    __tablename__ = "incidents"
    workspace_id = Column(ForeignKey("workspaces.id"), nullable=False, index=True)
    id = pk()
    title = label(140)
    created = stamp()
    owner_id = Column(ForeignKey("users.id"), nullable=False)


class Alert(Base):
    __tablename__ = "alerts"
    id = pk()
    capture_id = capture_fk()
    rule = Column(ForeignKey("rules.key"), nullable=False)
    timestamp = stamp()
    severity = label(16)
    confidence = label(16)
    subject = label(100)
    summary = label(256)
    evidence = Column(JSON, nullable=False)
    recommendation = label(300)
    status = label(16)
    incident_id = Column(ForeignKey("incidents.id", ondelete="SET NULL"))
    __table_args__ = (
        Index("ix_alert_status_time", "status", "timestamp"),
        CheckConstraint("status IN ('open','acknowledged','resolved')"),
    )


class Action(Base):
    __tablename__ = "analyst_actions"
    id = pk()
    alert_id = Column(ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(ForeignKey("users.id"), nullable=False)
    at = stamp()
    message = label(512)


class Audit(Base):
    __tablename__ = "audit_events"
    workspace_id = Column(ForeignKey("workspaces.id"), nullable=True, index=True)
    id = pk()
    user_id = Column(ForeignKey("users.id"))
    at = stamp()
    event = label(80)
    detail = label(300)


class Intel(Base):
    __tablename__ = "intel"
    workspace_id = Column(ForeignKey("workspaces.id"), primary_key=True)
    ip = Column(String(45), primary_key=True)
    at = stamp()
    result = Column(JSON, nullable=False)


class Setting(Base):
    __tablename__ = "settings"
    workspace_id = Column(ForeignKey("workspaces.id"), primary_key=True)
    key = Column(String(64), primary_key=True)
    value = Column(JSON, nullable=False)


class PacketSample(Base):
    """One bounded, separately loaded header sample per completed capture."""

    __tablename__ = "packet_samples"
    capture_id = Column(ForeignKey("captures.id", ondelete="CASCADE"), primary_key=True)
    headers = Column(JSON, nullable=False)


class Asset(Base):
    __tablename__ = "assets"
    id = pk()
    workspace_id = Column(ForeignKey("workspaces.id"), nullable=False, index=True)
    name = label(100)
    network = label(64)
    classification = label(32)
    provider = label(16)
    resource = label(256)
    __table_args__ = (UniqueConstraint("workspace_id", "network", "provider", "resource"),)


class Sensor(Base):
    __tablename__ = "sensors"
    id = pk()
    asset_id = Column(ForeignKey("assets.id"), nullable=False, index=True)
    name = label(100)
    secret_digest = Column(String(64), unique=True)
    last_seen = Column(Float)
    version = Column(String(64))
    interface = label(128)
    live = Column(Boolean, nullable=False, default=False)
    revoked = Column(Boolean, nullable=False, default=False)


class Telemetry(Base):
    __tablename__ = "telemetry"
    id = pk()
    workspace_id = Column(ForeignKey("workspaces.id"), nullable=False, index=True)
    asset_id = Column(ForeignKey("assets.id"))
    sensor_id = Column(ForeignKey("sensors.id"))
    source = label(32)
    source_key = label(64)
    observed = stamp()
    src = label(45)
    dst = label(45)
    sport = Column(Integer)
    dport = Column(Integer)
    protocol = label(32)
    byte_count = Column(BigInteger)
    packets = Column(BigInteger)
    direction = label(12)
    resource = label(256)
    evidence = Column(JSON, nullable=False)
    __table_args__ = (UniqueConstraint("workspace_id", "source", "source_key"),)


class Indicator(Base):
    __tablename__ = "indicators"
    id = pk()
    workspace_id = Column(ForeignKey("workspaces.id"), nullable=False, index=True)
    kind = label(10)
    value = label(256)
    confidence = Column(Integer, nullable=False)
    expires = Column(Float, nullable=False)
    source = label(160)
    __table_args__ = (UniqueConstraint("workspace_id", "kind", "value"),)


class Document(Base):
    __tablename__ = "documents"
    id = pk()
    workspace_id = Column(ForeignKey("workspaces.id"), nullable=False, index=True)
    owner_id = Column(ForeignKey("users.id"), nullable=False)
    name = label(160)
    collection = label(100)
    classification = label(16)
    allowed_roles = Column(JSON, nullable=False)
    allowed_users = Column(JSON, nullable=False)
    version = Column(Integer, nullable=False)
    modified = stamp()


class Chunk(Base):
    __tablename__ = "document_chunks"
    id = pk()
    document_id = Column(ForeignKey("documents.id", ondelete="CASCADE"), nullable=False, index=True)
    ordinal = Column(Integer, nullable=False)
    content = Column(String(2600), nullable=False)
    vector = Column(JSON, nullable=False)


class InvestigationNote(Base):
    __tablename__ = "ai_investigations"
    id = pk()
    workspace_id = Column(ForeignKey("workspaces.id"), nullable=False, index=True)
    user_id = Column(ForeignKey("users.id"), nullable=False)
    question = label(500)
    cited_versions = Column(JSON, nullable=False)
    subject = Column(JSON, nullable=False)
    created = stamp()


class TelemetrySignal(Base):
    __tablename__ = "telemetry_signals"
    id = pk()
    workspace_id = Column(ForeignKey("workspaces.id"), nullable=False, index=True)
    telemetry_id = Column(ForeignKey("telemetry.id"), nullable=False)
    incident_id = Column(ForeignKey("incidents.id"))
    rule = label(64)
    stream = label(64)
    src = label(45)
    dst = label(45)
    minute = Column(BigInteger, nullable=False)
    occurrences = Column(Integer, nullable=False)
    status = label(24)
    severity = label(10)
    confidence = label(10)
    __table_args__ = (UniqueConstraint("workspace_id", "stream", "rule", "src", "dst", "minute"),)


class Profile(Base):
    __tablename__ = "user_profiles"
    user_id = Column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    name = label(100)
    email = label(254)


class SensorAgent(Base):
    __tablename__ = "sensor_agents"
    sensor_id = Column(ForeignKey("sensors.id"), primary_key=True)
    enabled = Column(Boolean, nullable=False, default=True)
    enrollment_digest = Column(String(64), unique=True)
    expires = Column(Float)
    inventory = Column(JSON, nullable=False, default=dict)
    heartbeat = Column(Float)


class LiveSession(Base):
    __tablename__ = "live_sessions"
    id = pk()
    workspace_id = Column(ForeignKey("workspaces.id"), nullable=False, index=True)
    sensor_id = Column(ForeignKey("sensors.id"), nullable=False, index=True)
    # One physical capture per agent. NULL releases the slot while preserving history.
    slot = Column(ForeignKey("sensors.id"), unique=True)
    interface = label(192)
    config = Column(JSON, nullable=False)
    state = label(24)
    created = stamp()
    started = Column(Float)
    ended = Column(Float)
    confirmed = Column(Float)
    sequence = Column(Integer, nullable=False, default=0)
    packets = Column(BigInteger, nullable=False, default=0)
    byte_count = Column(BigInteger, nullable=False, default=0)
    dropped = Column(BigInteger, nullable=False, default=0)
    observations = Column(Integer, nullable=False, default=0)
    error = Column(String(128))


Index(
    "ix_telemetry_live_window", Telemetry.workspace_id, Telemetry.sensor_id, Telemetry.resource, Telemetry.id
)
