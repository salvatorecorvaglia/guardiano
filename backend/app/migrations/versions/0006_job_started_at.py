"""Record job runtime independently of lease renewal."""

import sqlalchemy as sa
from alembic import op

revision = "0006"
down_revision = "0005"


def upgrade():
    op.add_column("jobs", sa.Column("started_at", sa.DateTime(timezone=True), nullable=True))
    op.execute("UPDATE jobs SET started_at = locked_at WHERE status = 'running'")


def downgrade():
    op.drop_column("jobs", "started_at")
