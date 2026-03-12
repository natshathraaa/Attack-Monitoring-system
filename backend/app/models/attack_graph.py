from sqlalchemy import Integer, String, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column
from ..database import Base


class AttackGraphNode(Base):
    __tablename__ = "attack_graph_nodes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    node_id: Mapped[str] = mapped_column(String(50), unique=True, nullable=False)
    label: Mapped[str] = mapped_column(String(255), nullable=False)
    risk: Mapped[str] = mapped_column(String(20), nullable=False)  # entry, low, medium, high, critical


class AttackGraphEdge(Base):
    __tablename__ = "attack_graph_edges"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    source_id: Mapped[str] = mapped_column(String(50), ForeignKey("attack_graph_nodes.node_id"), nullable=False)
    target_id: Mapped[str] = mapped_column(String(50), ForeignKey("attack_graph_nodes.node_id"), nullable=False)
