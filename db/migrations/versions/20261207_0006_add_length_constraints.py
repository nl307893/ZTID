"""add length constraints

Revision ID: 20261207_0006
Revises: 20261203_0005
Create Date: 2026-12-07 09:15:00.000000
"""

from typing import Sequence, Union

from alembic import op

revision: str = "20261207_0006"
down_revision: Union[str, Sequence[str], None] = "20261203_0005"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_check_constraint(
        "tickets_description_max_length_check",
        "tickets",
        "char_length(description) <= 10000",
    )
    op.create_check_constraint(
        "comments_content_max_length_check",
        "comments",
        "char_length(content) <= 5000",
    )
    op.create_check_constraint(
        "webauthn_credentials_name_length_check",
        "webauthn_credentials",
        "char_length(btrim(name)) > 0 AND char_length(name) <= 64",
    )


def downgrade() -> None:
    op.drop_constraint(
        "webauthn_credentials_name_length_check",
        "webauthn_credentials",
        type_="check",
    )
    op.drop_constraint(
        "comments_content_max_length_check",
        "comments",
        type_="check",
    )
    op.drop_constraint(
        "tickets_description_max_length_check",
        "tickets",
        type_="check",
    )
