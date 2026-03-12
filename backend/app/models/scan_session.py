from sqlalchemy import Integer, String, DateTime, func
from sqlalchemy.orm import Mapped, mapped_column
from ..database import Base


class ScanSession(Base):
    __tablename__ = "scan_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    target: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="running")
    scan_type: Mapped[str] = mapped_column(String(20), default="nmap")
    discovery_source: Mapped[str] = mapped_column(String(20), default="nmap")
    approval_id: Mapped[str] = mapped_column(String(100), nullable=True)
    started_at: Mapped[str] = mapped_column(DateTime, server_default=func.now())
    completed_at: Mapped[str] = mapped_column(DateTime, nullable=True)
    hosts_scanned: Mapped[int] = mapped_column(Integer, default=0)
    new_assets: Mapped[int] = mapped_column(Integer, default=0)
    new_vulnerabilities: Mapped[int] = mapped_column(Integer, default=0)
    error_message: Mapped[str] = mapped_column(String(500), nullable=True)
