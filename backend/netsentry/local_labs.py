"""Optional host-operated sensor enrollment for a private NetSentry installation."""

import hashlib
import hmac
import ipaddress
from sqlalchemy import select
from .config import DATA
from .db import audit
from .models import Asset, Membership, Sensor, SensorAgent, Setting, Workspace
from .worker import seed_workspace


def signup_lab(db, user):
    if not (DATA / "laptop-labs.enabled").is_file():
        return
    workspace = Workspace(name=f"{user.username}'s lab")
    db.add(workspace)
    db.flush()
    seed_workspace(db, workspace.id)
    db.add(Membership(user_id=user.id, workspace_id=workspace.id, role="administrator"))
    db.info["workspace_id"] = workspace.id
    audit(db, user.id, "workspace.create", "Private lab created during registration")


def enroll_lab(db, workspace_id, network, master):
    """Local-only installation path. Never reissue a rotated or revoked credential."""
    network = str(ipaddress.ip_network(network, strict=True))
    marker = db.get(Setting, (workspace_id, "managed_laptop_sensor"))
    if marker:
        sensor = db.scalar(
            select(Sensor)
            .join(Asset)
            .where(
                Sensor.id == marker.value,
                Asset.workspace_id == workspace_id,
                Asset.network == network,
                Asset.resource == "managed-laptop",
            )
        )
        if not sensor or sensor.revoked:
            return None
    else:
        asset = db.scalar(
            select(Asset).where(
                Asset.workspace_id == workspace_id,
                Asset.network == network,
                Asset.provider == "local",
                Asset.resource == "managed-laptop",
            )
        )
        if asset is None:
            asset = Asset(
                workspace_id=workspace_id,
                network=network,
                resource="managed-laptop",
                name="Laptop Wi-Fi scope",
                provider="local",
                classification="non-global",
            )
            db.add(asset)
            db.flush()
        sensor = Sensor(asset_id=asset.id, name="Laptop Wi-Fi", interface="", live=False)
        db.add(sensor)
        db.flush()
        db.add(SensorAgent(sensor_id=sensor.id))
        db.add(Setting(workspace_id=workspace_id, key="managed_laptop_sensor", value=sensor.id))
        db.info["workspace_id"] = workspace_id
        audit(db, None, "sensor.local.enroll", f"Host-authorized laptop sensor {sensor.id}")
    token = hmac.new(master, f"live/v1/{workspace_id}/{sensor.id}".encode(), hashlib.sha256).hexdigest()
    hashed = hashlib.sha256(token.encode()).hexdigest()
    if marker and not hmac.compare_digest(hashed, sensor.secret_digest or ""):
        return None
    if not marker:
        sensor.secret_digest = hashed
    return sensor.id, token
