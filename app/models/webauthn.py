from datetime import datetime
from typing import Optional
from uuid import UUID, uuid4

from sqlalchemy import DateTime, Enum, ForeignKey, String, Text
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.sql import func
from webauthn.helpers.structs import AuthenticatorTransport, CredentialDeviceType

from .base import Base


class WebAuthnChallenge(Base):
    __tablename__ = "webauthn_challenges"

    challenge_id: Mapped[UUID] = mapped_column(primary_key=True, default_factory=uuid4)
    user_id: Mapped[UUID] = mapped_column(ForeignKey("users.id"))
    challenge: Mapped[bytes]
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class WebAuthnCredential(Base):
    __tablename__ = "webauthn_credentials"

    credential_id: Mapped[bytes] = mapped_column(primary_key=True)
    user_id: Mapped[UUID] = mapped_column(ForeignKey("users.id"), index=True)
    credential_public_key: Mapped[bytes]
    sign_count: Mapped[int]
    name: Mapped[str] = mapped_column(String(100))
    aaguid: Mapped[UUID] = mapped_column(
        ForeignKey("webauthn_known_authenticators.aaguid")
    )
    transports: Mapped[Optional[list[AuthenticatorTransport]]] = mapped_column(
        ARRAY(Enum(AuthenticatorTransport))
    )
    device_type: Mapped[CredentialDeviceType] = mapped_column(
        Enum(CredentialDeviceType)
    )
    backed_up: Mapped[bool]
    registered_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    last_used: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), default=None
    )

    cmds_data: Mapped["KnownAuthenticators"] = relationship()


class KnownAuthenticators(Base):
    __tablename__ = "webauthn_known_authenticators"

    aaguid: Mapped[UUID] = mapped_column(primary_key=True)
    friendly_name: Mapped[Optional[str]] = mapped_column(String(63))
    icon: Mapped[Optional[str]] = mapped_column(Text)
