"""Expand the membership role constraint without changing existing grants."""

from alembic import op
import sqlalchemy as sa

revision = "d3b21fe981a2"
down_revision = "c82d39ba2104"
branch_labels = depends_on = None


def replace_roles(roles):
    table = "workspace_memberships"
    checks = sa.inspect(op.get_bind()).get_check_constraints(table)
    with op.batch_alter_table(table) as batch:
        for check in checks:
            if check["name"] and "role" in check["sqltext"]:
                batch.drop_constraint(check["name"], type_="check")
        batch.create_check_constraint("ck_workspace_member_role", f"role IN ({roles})")


def upgrade():
    replace_roles("'administrator','analyst','junior','auditor','viewer'")


def downgrade():
    if (
        op.get_bind()
        .execute(
            sa.text(
                "SELECT 1 FROM workspace_memberships WHERE role NOT IN ('administrator','analyst') LIMIT 1"
            )
        )
        .first()
    ):
        raise RuntimeError("Reassign extended roles before downgrading.")
    replace_roles("'administrator','analyst'")
