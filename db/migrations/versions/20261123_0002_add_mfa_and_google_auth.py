"""Add MFA and Google authentication fields."""

from alembic import op


revision = "20261123_0002"
down_revision = "20261111_0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE users ALTER COLUMN password_hash DROP NOT NULL")
    op.execute("ALTER TABLE users ADD COLUMN totp_secret_encrypted TEXT")
    # mfa_enabled -> totp_enabled
    op.execute("ALTER TABLE users ADD COLUMN totp_enabled BOOLEAN NOT NULL DEFAULT FALSE")
    op.execute("ALTER TABLE users ADD COLUMN mfa_enabled_at TIMESTAMPTZ")
    op.execute("ALTER TABLE users ADD COLUMN google_subject TEXT")
    op.execute("ALTER TABLE users ADD COLUMN auth_provider TEXT NOT NULL DEFAULT 'password'")
    op.execute("CREATE UNIQUE INDEX users_google_subject_key ON users (google_subject)")

    op.execute(
        """
        CREATE TABLE mfa_challenges (
            id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
            challenge_hash TEXT NOT NULL UNIQUE,
            expires_at TIMESTAMPTZ NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            consumed_at TIMESTAMPTZ
        )
        """
    )
    op.execute(
        """
        CREATE TABLE mfa_recovery_codes (
            id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
            code_hash TEXT NOT NULL UNIQUE,
            used_at TIMESTAMPTZ
        )
        """
    )
    op.execute(
        """
        CREATE TABLE oauth_states (
            id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            state_hash TEXT NOT NULL UNIQUE,
            nonce_hash TEXT NOT NULL UNIQUE,
            expires_at TIMESTAMPTZ NOT NULL,
            consumed_at TIMESTAMPTZ,
            browser_binding_hash TEXT NOT NULL,
            code_verifier TEXT NOT NULL
        )
        """
    )
    op.execute(
        """
        CREATE TABLE oauth_exchange_codes (
            id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
            code_hash TEXT NOT NULL UNIQUE,
            expires_at TIMESTAMPTZ NOT NULL,
            consumed_at TIMESTAMPTZ
        )
        """
    )


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS oauth_exchange_codes")
    op.execute("DROP TABLE IF EXISTS oauth_states")
    op.execute("DROP TABLE IF EXISTS mfa_recovery_codes")
    op.execute("DROP TABLE IF EXISTS mfa_challenges")
    op.execute("DROP INDEX IF EXISTS users_google_subject_key")
    op.execute("ALTER TABLE users DROP COLUMN IF EXISTS auth_provider")
    op.execute("ALTER TABLE users DROP COLUMN IF EXISTS google_subject")
    op.execute("ALTER TABLE users DROP COLUMN IF EXISTS mfa_enabled_at")
    # mfa_enabled -> totp_enabled
    op.execute("ALTER TABLE users DROP COLUMN IF EXISTS totp_enabled")
    op.execute("ALTER TABLE users DROP COLUMN IF EXISTS totp_secret_encrypted")
    op.execute("UPDATE users SET password_hash = '' WHERE password_hash IS NULL")
    op.execute("ALTER TABLE users ALTER COLUMN password_hash SET NOT NULL")
