"""Index asset and component substring searches."""

from alembic import op

revision = "0007"
down_revision = "0006"

INDEXES = (
    ("ix_assets_name_trgm", "assets", "name"),
    ("ix_components_name_trgm", "components", "name"),
    ("ix_components_purl_trgm", "components", "purl"),
)


def upgrade():
    for name, table, column in INDEXES:
        op.create_index(
            name, table, [column], postgresql_using="gin", postgresql_ops={column: "gin_trgm_ops"}
        )


def downgrade():
    for name, table, _ in reversed(INDEXES):
        op.drop_index(name, table_name=table)
