"""passkeys

Revision ID: 20261203_0005
Revises: 20261202_0004
Create Date: 2026-12-03 01:09:41.424917
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "20261203_0005"
down_revision: Union[str, Sequence[str], None] = "20261202_0004"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # New enums
    sa.Enum("MFA", "PASSKEY", name="webauthncredtype").create(op.get_bind())
    sa.Enum("REGISTER", "AUTHENTICATE", name="webauthnchallengepurpose").create(
        op.get_bind()
    )
    # webauthn_challenges:
    # Drop old constraints
    op.drop_constraint(
        "ck_webauthn_challenges_purpose", "webauthn_challenges", type_="check"
    )
    op.drop_constraint(
        "ck_webauthn_challenges_mfa_link", "webauthn_challenges", type_="check"
    )
    # Add not nullable type (nullable -> set to MFA -> not nullable)
    op.add_column(
        "webauthn_challenges",
        sa.Column(
            "type",
            sa.Enum("MFA", "PASSKEY", name="webauthncredtype", create_type=False),
            nullable=True,
        ),
    )
    op.execute("UPDATE webauthn_challenges SET type = 'MFA'")
    op.alter_column(
        "webauthn_challenges",
        "type",
        existing_type=sa.Enum("MFA", "PASSKEY", name="webauthncredtype"),
        nullable=False,
    )
    # Make user_id nullable
    op.alter_column(
        "webauthn_challenges", "user_id", existing_type=sa.UUID(), nullable=True
    )
    # Convert purpose to enum
    op.alter_column(
        "webauthn_challenges",
        "purpose",
        existing_type=sa.VARCHAR(length=16),
        type_=sa.Enum(
            "REGISTER",
            "AUTHENTICATE",
            name="webauthnchallengepurpose",
            create_type=False,
        ),
        existing_nullable=False,
        postgresql_using="upper(purpose)::webauthnchallengepurpose",
    )
    # Create new constraints
    op.create_check_constraint(
        "ck_webauthn_challenges_mfa_link",
        "webauthn_challenges",
        "(type = 'MFA' AND purpose = 'AUTHENTICATE') = (mfa_challenge_id IS NOT NULL)",
    )
    op.create_check_constraint(
        "ck_webauthn_challenges_user_id_except_passkey_auth",
        "webauthn_challenges",
        "user_id IS NOT NULL OR (type = 'PASSKEY' AND purpose = 'AUTHENTICATE')",
    )
    # webauthn_credentials:
    # Add not nullable type (nullable -> set to MFA -> not nullable)
    op.add_column(
        "webauthn_credentials",
        sa.Column(
            "type",
            sa.Enum("MFA", "PASSKEY", name="webauthncredtype", create_type=False),
            nullable=True,
        ),
    )
    op.execute("UPDATE webauthn_credentials SET type = 'MFA'")
    op.alter_column(
        "webauthn_credentials",
        "type",
        existing_type=sa.Enum("MFA", "PASSKEY", name="webauthncredtype"),
        nullable=False,
    )
    # Drop foreign key on AAGUID, since we should accept unknown values
    op.drop_constraint(
        op.f("webauthn_credentials_aaguid_fkey"),
        "webauthn_credentials",
        type_="foreignkey",
    )


def downgrade() -> None:
    # webauthn_credentials:
    # Creating foreign key may fail if there is a value that does not exist in known authenticators. I don't want to bother with this now
    op.create_foreign_key(
        op.f("webauthn_credentials_aaguid_fkey"),
        "webauthn_credentials",
        "webauthn_known_authenticators",
        ["aaguid"],
        ["aaguid"],
    )
    # !!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
    # !!! DELETE passkey credentials !!!
    # !!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
    # These cannot exist in the previous version - this downgrade causes data loss!
    op.execute("DELETE FROM webauthn_credentials WHERE type = 'PASSKEY'")
    op.drop_column("webauthn_credentials", "type")
    # webauthn_challenges:
    # Drop new constraints
    op.drop_constraint(
        "ck_webauthn_challenges_user_id_except_passkey_auth",
        "webauthn_challenges",
        type_="check",
    )
    op.drop_constraint(
        "ck_webauthn_challenges_mfa_link", "webauthn_challenges", type_="check"
    )
    # Convert purpose back to VARCHAR
    op.alter_column(
        "webauthn_challenges",
        "purpose",
        existing_type=sa.Enum(
            "REGISTER", "AUTHENTICATE", name="webauthnchallengepurpose"
        ),
        type_=sa.VARCHAR(length=16),
        existing_nullable=False,
        postgresql_using="lower(purpose::text)",
    )
    # Make user_id not nullable
    op.alter_column(
        "webauthn_challenges", "user_id", existing_type=sa.UUID(), nullable=False
    )
    # Drop type column
    op.drop_column("webauthn_challenges", "type")
    # Restore previous constraints
    op.create_check_constraint(
        "ck_webauthn_challenges_mfa_link",
        "webauthn_challenges",
        "(purpose = 'authenticate') = (mfa_challenge_id IS NOT NULL)",
    )
    op.create_check_constraint(
        "ck_webauthn_challenges_purpose",
        "webauthn_challenges",
        "purpose IN ('register', 'authenticate')",
    )
    # Drop new types
    sa.Enum("REGISTER", "AUTHENTICATE", name="webauthnchallengepurpose").drop(
        op.get_bind()
    )
    sa.Enum("MFA", "PASSKEY", name="webauthncredtype").drop(op.get_bind())
    # ### end Alembic commands ###
