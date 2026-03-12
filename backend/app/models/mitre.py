from sqlalchemy import Integer, String, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column
from ..database import Base


class MitreTechnique(Base):
    __tablename__ = "mitre_techniques"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    technique_id: Mapped[str] = mapped_column(String(20), unique=True, nullable=False)  # e.g. T1190
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    tactic: Mapped[str] = mapped_column(String(100), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False)


class MitreAssetMapping(Base):
    __tablename__ = "mitre_asset_mappings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    technique_id: Mapped[str] = mapped_column(String(20), ForeignKey("mitre_techniques.technique_id"), nullable=False)
    asset_name: Mapped[str] = mapped_column(String(255), nullable=False)
