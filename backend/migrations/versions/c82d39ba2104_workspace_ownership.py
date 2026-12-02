"""Backfill the original lab, retaining integer IDs and capture-owned descendants."""

from alembic import op
import sqlalchemy as sa

revision = "c82d39ba2104"
down_revision = "e31716022c61"
branch_labels = depends_on = None


def upgrade():
    op.create_table(
        "workspaces",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("name", sa.String(100), nullable=False),
    )
    # Let the database allocate the first ID, including advancement of PostgreSQL's sequence.
    op.execute("INSERT INTO workspaces (name) VALUES ('Legacy lab')")
    op.create_table(
        "workspace_memberships",
        sa.Column("workspace_id", sa.Integer, sa.ForeignKey("workspaces.id"), primary_key=True),
        sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id"), primary_key=True),
        sa.Column("role", sa.String(16), nullable=False),
        sa.CheckConstraint("role IN ('administrator','analyst')"),
    )
    op.create_index("ix_workspace_memberships_user_id", "workspace_memberships", ["user_id"])
    op.execute("INSERT INTO workspace_memberships SELECT 1,id,role FROM users")
    op.create_table(
        "workspace_rules",
        sa.Column("workspace_id", sa.Integer, sa.ForeignKey("workspaces.id"), primary_key=True),
        sa.Column("key", sa.String(32), sa.ForeignKey("rules.key"), primary_key=True),
        sa.Column("enabled", sa.Boolean, nullable=False),
        sa.Column("threshold", sa.Integer, nullable=False),
        sa.CheckConstraint("threshold > 0"),
    )
    op.execute("INSERT INTO workspace_rules SELECT 1,key,enabled,threshold FROM rules")
    bind = op.get_bind()
    names = {"uq": "uq_%(table_name)s_%(column_0_name)s", "pk": "pk_%(table_name)s"}
    for table in ("captures", "incidents", "audit_events", "settings", "intel"):
        op.add_column(table, sa.Column("workspace_id", sa.Integer))
        op.execute(f"UPDATE {table} SET workspace_id=1")
        inspector = sa.inspect(bind)
        preserved_checks = [
            sa.CheckConstraint(item["sqltext"], name="ck_captures_status")
            for item in inspector.get_check_constraints(table)
            if table == "captures" and not item["name"] and bind.dialect.name == "sqlite"
        ]
        with op.batch_alter_table(table, naming_convention=names, table_args=preserved_checks) as batch:
            batch.create_foreign_key("fk_" + table + "_workspace", "workspaces", ["workspace_id"], ["id"])
            if table != "audit_events":
                batch.alter_column("workspace_id", existing_type=sa.Integer, nullable=False)
            if table == "captures":
                old = next(
                    c for c in inspector.get_unique_constraints(table) if c["column_names"] == ["digest"]
                )
                batch.drop_constraint(old["name"] or "uq_captures_digest", type_="unique")
                batch.create_unique_constraint("uq_workspace_capture_digest", ["workspace_id", "digest"])
            if table in ("settings", "intel"):
                old = inspector.get_pk_constraint(table)
                batch.drop_constraint(old["name"] or "pk_" + table, type_="primary")
                batch.create_primary_key("pk_" + table, ["workspace_id", *old["constrained_columns"]])
            else:
                batch.create_index("ix_" + table + "_workspace_id", ["workspace_id"])


def downgrade():
    raise RuntimeError(
        "Restore the verified pre-workspace backup with the previous application. A single-lab schema cannot represent independent workspaces."
    )
