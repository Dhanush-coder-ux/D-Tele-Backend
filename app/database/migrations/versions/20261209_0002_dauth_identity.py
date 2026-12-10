"""Store the stable DAuth identity on a DTele account."""

from alembic import op
import sqlalchemy as sa


revision = "20261209_0002"
down_revision = "20261204_0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("users") as batch:
        batch.add_column(sa.Column("dauth_identity", sa.String(length=64), nullable=True))
        batch.create_unique_constraint("uq_users_dauth_identity", ["dauth_identity"])


def downgrade() -> None:
    with op.batch_alter_table("users") as batch:
        batch.drop_constraint("uq_users_dauth_identity", type_="unique")
        batch.drop_column("dauth_identity")
