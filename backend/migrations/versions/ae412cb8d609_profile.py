"""Optional self-managed account profile."""

from alembic import op
import sqlalchemy as sa

revision = "ae412cb8d609"
down_revision = "cf13c441bcf4"
branch_labels = depends_on = None


def upgrade():
    op.create_table(
        "user_profiles",
        sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("email", sa.String(254), nullable=False),
    )


def downgrade():
    op.drop_table("user_profiles")
