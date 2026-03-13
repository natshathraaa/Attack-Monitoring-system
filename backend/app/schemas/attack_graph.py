from pydantic import BaseModel


class NodeData(BaseModel):
    id: str
    label: str
    risk: str


class GraphNode(BaseModel):
    data: NodeData


class EdgeData(BaseModel):
    source: str
    target: str


class GraphEdge(BaseModel):
    data: EdgeData


class AttackGraphResponse(BaseModel):
    nodes: list[GraphNode]
    edges: list[GraphEdge]


class SimulationStep(BaseModel):
    node: str
    label: str
    technique: str


class AttackSimulation(BaseModel):
    id: str
    name: str
    description: str
    path: list[SimulationStep]
