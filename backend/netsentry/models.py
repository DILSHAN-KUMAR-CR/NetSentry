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
    digest = Column(String(64), unique=True, nullable=False)
    file_key = label(40)
    size = Column(Integer, nullable=False)
    created = stamp()
    uploader = Column(ForeignKey("users.id"), nullable=False)
    status = label(16)
    stats = Column(JSON, nullable=False, default=dict)
    error = Column(String(220))
    __table_args__ = (CheckConstraint("status IN ('queued','processing','complete','failed')"),)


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
    id = pk()
    user_id = Column(ForeignKey("users.id"))
    at = stamp()
    event = label(80)
    detail = label(300)


class Intel(Base):
    __tablename__ = "intel"
    ip = Column(String(45), primary_key=True)
    at = stamp()
    result = Column(JSON, nullable=False)


class Setting(Base):
    __tablename__ = "settings"
    key = Column(String(64), primary_key=True)
    value = Column(JSON, nullable=False)


class PacketSample(Base):
    """One bounded, separately loaded header sample per completed capture."""

    __tablename__ = "packet_samples"
    capture_id = Column(ForeignKey("captures.id", ondelete="CASCADE"), primary_key=True)
    headers = Column(JSON, nullable=False)
