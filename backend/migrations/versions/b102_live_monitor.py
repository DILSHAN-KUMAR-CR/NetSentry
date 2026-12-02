"""Agent inventory, one-use enrollment and bounded live capture history."""

from alembic import op
import sqlalchemy as sa

revision = "b102c82de710"
down_revision = "ae412cb8d609"
branch_labels = depends_on = None


def upgrade():
    op.create_table(
        "sensor_agents",
        sa.Column("sensor_id", sa.Integer, sa.ForeignKey("sensors.id"), primary_key=True),
        sa.Column("enabled", sa.Boolean, nullable=False),
        sa.Column("enrollment_digest", sa.String(64), unique=True),
        sa.Column("expires", sa.Float),
        sa.Column("inventory", sa.JSON, nullable=False),
        sa.Column("heartbeat", sa.Float),
    )
    op.create_table(
        "live_sessions",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("workspace_id", sa.Integer, sa.ForeignKey("workspaces.id"), nullable=False, index=True),
        sa.Column("sensor_id", sa.Integer, sa.ForeignKey("sensors.id"), nullable=False, index=True),
        sa.Column("slot", sa.Integer, sa.ForeignKey("sensors.id"), unique=True),
        sa.Column("interface", sa.String(192), nullable=False),
        sa.Column("config", sa.JSON, nullable=False),
        sa.Column("state", sa.String(24), nullable=False),
        sa.Column("created", sa.Float, nullable=False),
        sa.Column("started", sa.Float),
        sa.Column("ended", sa.Float),
        sa.Column("confirmed", sa.Float),
        sa.Column("sequence", sa.Integer, nullable=False),
        sa.Column("packets", sa.BigInteger, nullable=False),
        sa.Column("byte_count", sa.BigInteger, nullable=False),
        sa.Column("dropped", sa.BigInteger, nullable=False),
        sa.Column("observations", sa.Integer, nullable=False),
        sa.Column("error", sa.String(128)),
    )
    op.create_index("ix_telemetry_live_window", "telemetry", ["workspace_id", "sensor_id", "resource", "id"])


def downgrade():
    op.drop_index("ix_telemetry_live_window", table_name="telemetry")
    op.drop_table("live_sessions")
    op.drop_table("sensor_agents")
