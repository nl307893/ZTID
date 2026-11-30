from .base import Base
from datetime import datetime
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy import DateTime, CheckConstraint

class Metadata(Base):
    __tablename__ = "metadata"
    __table_args__ = (
        CheckConstraint("id = 1", name="singleton"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, default=1)
    fido_cmds_last_check: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    fido_cmds_no: Mapped[int]
