"""Invalidate legacy recovery links and remove plaintext from queued mail."""

from alembic import op

revision = "0005"
down_revision = "0004"


def upgrade():
    op.execute("UPDATE password_resets SET used_at = now() WHERE used_at IS NULL")
    op.execute("""
        UPDATE jobs
        SET payload = '{"kind":"password_reset"}'::jsonb,
            status = CASE WHEN status IN ('queued', 'running') THEN 'done' ELSE status END,
            finished_at = COALESCE(finished_at, now()), locked_at = NULL, claim_token = NULL,
            last_error = NULL
        WHERE kind = 'email.send' AND payload->>'kind' = 'password_reset'
          AND NOT payload ? 'encrypted_token'
    """)


def downgrade():
    # Invalidated credentials and removed plaintext cannot be restored.
    pass
