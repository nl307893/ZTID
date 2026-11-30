"""Add webauthn tables, totp last used step and metadata table.

Revision ID: 20261130_0003
Revises: 20261123_0002
Create Date: 2026-11-30 00:00:00.000000

"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import ARRAY, UUID, BYTEA

# revision identifiers, used by Alembic.
revision = "20261130_0003"
down_revision = "20261123_0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 1. Dodanie kolumny totp_last_used_step do tabeli users
    op.add_column("users", sa.Column("totp_last_used_step", sa.Integer(), nullable=True))

    # 2. Utworzenie tabeli metadata (singleton)
    op.create_table(
        "metadata",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("fido_cmds_last_check", sa.DateTime(timezone=True), nullable=False),
        sa.Column("fido_cmds_no", sa.Integer(), nullable=False),
        sa.CheckConstraint("id = 1", name="singleton"),
        sa.PrimaryKeyConstraint("id"),
    )

    # 3. Utworzenie tabeli znanych uwierzytelniaczy (Known Authenticators)
    op.create_table(
        "webauthn_known_authenticators",
        sa.Column("aaguid", UUID(), nullable=False),
        sa.Column("friendly_name", sa.String(length=63), nullable=True),
        sa.Column("icon", sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint("aaguid"),
    )

    # 4. Utworzenie tabeli wyzwań WebAuthn (Challenges)
    op.create_table(
        "webauthn_challenges",
        sa.Column("challenge_id", UUID(), nullable=False),
        sa.Column("user_id", UUID(), nullable=False),
        sa.Column("challenge", BYTEA(), nullable=False),
        sa.Column("purpose", sa.String(length=16), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("mfa_challenge_id", UUID(), nullable=True),
        sa.CheckConstraint("purpose IN ('register', 'authenticate')", name="ck_webauthn_challenges_purpose"),
        sa.CheckConstraint("(purpose = 'authenticate') = (mfa_challenge_id IS NOT NULL)", name="ck_webauthn_challenges_mfa_link"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ),
        sa.ForeignKeyConstraint(["mfa_challenge_id"], ["mfa_challenges.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("challenge_id"),
    )
    op.create_index("ix_webauthn_challenges_created_at", "webauthn_challenges", ["created_at"], unique=False)
    op.create_index("ix_webauthn_challenges_mfa_challenge_id", "webauthn_challenges", ["mfa_challenge_id"], unique=False)
    op.create_index("ix_webauthn_challenges_user_purpose_created", "webauthn_challenges", ["user_id", "purpose", "created_at"], unique=False)

    # 5. Utworzenie typów ENUM w PostgreSQL dla transportów i urządzeń
    op.execute("CREATE TYPE authenticatortransport AS ENUM ('USB', 'NFC', 'BLE', 'INTERNAL', 'HYBRID')")
    op.execute("CREATE TYPE credentialdevicetype AS ENUM ('SINGLE_DEVICE', 'MULTI_DEVICE')")

    # 6. Utworzenie tabeli poświadczeń WebAuthn (Credentials)
    op.create_table(
        "webauthn_credentials",
        sa.Column("credential_id", BYTEA(), nullable=False),
        sa.Column("user_id", UUID(), nullable=False),
        sa.Column("credential_public_key", BYTEA(), nullable=False),
        sa.Column("sign_count", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=100), nullable=False),
        sa.Column("aaguid", UUID(), nullable=False),
        sa.Column("transports", ARRAY(sa.Enum('USB', 'NFC', 'BLE', 'INTERNAL', 'HYBRID', name='authenticatortransport', create_type=False)), nullable=True),
        sa.Column("device_type", sa.Enum('SINGLE_DEVICE', 'MULTI_DEVICE', name='credentialdevicetype', create_type=False), nullable=False),
        sa.Column("backed_up", sa.Boolean(), nullable=False),
        sa.Column("registered_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("last_used", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["aaguid"], ["webauthn_known_authenticators.aaguid"], ),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ),
        sa.PrimaryKeyConstraint("credential_id"),
    )
    op.create_index("ix_webauthn_credentials_user_id", "webauthn_credentials", ["user_id"], unique=False)


def downgrade() -> None:
    # Usunięcie w odwrotnej kolejności
    op.drop_index("ix_webauthn_credentials_user_id", table_name="webauthn_credentials")
    op.drop_table("webauthn_credentials")
    
    op.execute("DROP TYPE IF EXISTS credentialdevicetype")
    op.execute("DROP TYPE IF EXISTS authenticatortransport")
    
    op.drop_index("ix_webauthn_challenges_user_purpose_created", table_name="webauthn_challenges")
    op.drop_index("ix_webauthn_challenges_mfa_challenge_id", table_name="webauthn_challenges")
    op.drop_index("ix_webauthn_challenges_created_at", table_name="webauthn_challenges")
    op.drop_table("webauthn_challenges")
    
    op.drop_table("webauthn_known_authenticators")
    op.drop_table("metadata")
    
    op.drop_column("users", "totp_last_used_step")