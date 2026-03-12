from sqlalchemy import Integer, String, Float, DateTime, func
from sqlalchemy.orm import Mapped, mapped_column
from ..database import Base


class Asset(Base):
    __tablename__ = "assets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    type: Mapped[str] = mapped_column(String(100), nullable=False)
    ip: Mapped[str] = mapped_column(String(45), nullable=False)
    risk: Mapped[float] = mapped_column(Float, default=0.0)
    status: Mapped[str] = mapped_column(String(20), default="Active")
    discovery_source: Mapped[str] = mapped_column(String(20), default="manual")
    discovered_at: Mapped[str] = mapped_column(DateTime, server_default=func.now())
    last_scanned: Mapped[str] = mapped_column(DateTime, nullable=True)
    last_seen_at: Mapped[str] = mapped_column(DateTime, nullable=True)
