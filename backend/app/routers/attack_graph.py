from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from ..database import get_db
from ..models.asset import Asset
from ..models.vulnerability import Vulnerability
from ..schemas.attack_graph import AttackGraphResponse, GraphNode, GraphEdge, NodeData, EdgeData, AttackSimulation, SimulationStep
from ..config import get_settings

router = APIRouter()


@router.get("/", response_model=AttackGraphResponse)
async def get_attack_graph(
    source: str = Query("real", description="real|demo|all"),
    db: AsyncSession = Depends(get_db),
):
    settings = get_settings()
    asset_query = select(Asset)
    if not settings.DEMO_VISIBLE:
        asset_query = asset_query.where(Asset.discovery_source != "demo")
    elif source == "demo":
        asset_query = asset_query.where(Asset.discovery_source == "demo")
    elif source != "all":
        asset_query = asset_query.where(Asset.discovery_source != "demo")

    vuln_query = select(Vulnerability)
    if not settings.DEMO_VISIBLE:
        vuln_query = vuln_query.where(Vulnerability.discovery_source != "demo")
    elif source == "demo":
        vuln_query = vuln_query.where(Vulnerability.discovery_source == "demo")
    elif source != "all":
        vuln_query = vuln_query.where(Vulnerability.discovery_source != "demo")

    assets = (await db.execute(asset_query.order_by(Asset.risk.desc()))).scalars().all()
    vulns = (await db.execute(vuln_query)).scalars().all()

    nodes = [GraphNode(data=NodeData(id="internet", label="Internet", risk="entry"))]
    edges: list[GraphEdge] = []

    for asset in assets:
        node_id = f"asset-{asset.id}"
        if asset.risk >= 8:
            risk = "critical"
        elif asset.risk >= 6:
            risk = "high"
        elif asset.risk >= 4:
            risk = "medium"
        else:
            risk = "low"
        nodes.append(GraphNode(data=NodeData(id=node_id, label=f"{asset.name} ({asset.ip})", risk=risk)))

        if asset.risk >= 6 or asset.status == "Active":
            edges.append(GraphEdge(data=EdgeData(source="internet", target=node_id)))

    # Infer lateral movement edges from vulnerabilities affecting different assets.
    asset_nodes = {f"asset-{a.id}": a for a in assets}
    critical_assets = [n for n, a in asset_nodes.items() if a.risk >= 8]
    high_assets = [n for n, a in asset_nodes.items() if 6 <= a.risk < 8]

    for src in high_assets:
        for dst in critical_assets:
            if src != dst:
                edges.append(GraphEdge(data=EdgeData(source=src, target=dst)))

    # Ensure graph is not empty when no real assets exist yet.
    if len(nodes) == 1:
        nodes.append(GraphNode(data=NodeData(id="no-assets", label="No real assets yet", risk="low")))
        edges.append(GraphEdge(data=EdgeData(source="internet", target="no-assets")))

    return AttackGraphResponse(nodes=nodes, edges=edges)


@router.get("/simulations", response_model=list[AttackSimulation])
async def get_attack_simulations(
    source: str = Query("real", description="real|demo|all"),
    db: AsyncSession = Depends(get_db),
):
    settings = get_settings()
    vuln_query = select(Vulnerability).order_by(Vulnerability.discovered_at.desc())
    if not settings.DEMO_VISIBLE:
        vuln_query = vuln_query.where(Vulnerability.discovery_source != "demo")
    elif source == "demo":
        vuln_query = vuln_query.where(Vulnerability.discovery_source == "demo")
    elif source != "all":
        vuln_query = vuln_query.where(Vulnerability.discovery_source != "demo")

    vulns = (await db.execute(vuln_query)).scalars().all()
    simulations: list[AttackSimulation] = []
    for idx, vuln in enumerate(vulns[:5], start=1):
        simulations.append(
            AttackSimulation(
                id=f"sim-{vuln.id}",
                name=f"Exploit path on {vuln.asset_name}",
                description=f"Rule-based simulation generated from {vuln.severity} finding.",
                path=[
                    SimulationStep(node="internet", label="External Reconnaissance", technique="T1046 - Network Service Discovery"),
                    SimulationStep(node=f"asset-{vuln.asset_id}", label=f"Exploit {vuln.asset_name}", technique=vuln.issue),
                    SimulationStep(node=f"asset-{vuln.asset_id}", label="Privilege Expansion", technique="T1068 - Exploitation for Privilege Escalation"),
                ],
            )
        )

    if not simulations:
        simulations.append(
            AttackSimulation(
                id="sim-empty",
                name="No active attack simulation",
                description="Run a real scan to generate attack simulations from discovered vulnerabilities.",
                path=[
                    SimulationStep(node="internet", label="Awaiting discovery", technique="No techniques mapped yet"),
                ],
            )
        )

    return simulations
