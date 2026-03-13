from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from ..database import get_db
from ..models.vulnerability import Vulnerability
from ..schemas.vulnerability import VulnerabilityCreate, VulnerabilityUpdate, VulnerabilityResponse
from ..config import get_settings

router = APIRouter()


@router.get("/", response_model=list[VulnerabilityResponse])
async def list_vulnerabilities(
    severity: str | None = Query(None, description="Filter: critical, high, medium, low"),
    status: str | None = Query(None, description="Filter: open, remediated, acknowledged"),
    asset_name: str | None = Query(None, description="Filter by asset name"),
    source: str = Query("real", description="real|demo|all"),
    db: AsyncSession = Depends(get_db),
):
    settings = get_settings()
    query = select(Vulnerability)
    if not settings.DEMO_VISIBLE:
        query = query.where(Vulnerability.discovery_source != "demo")
    elif source == "demo":
        query = query.where(Vulnerability.discovery_source == "demo")
    elif source != "all":
        query = query.where(Vulnerability.discovery_source != "demo")
    if severity:
        query = query.where(Vulnerability.severity == severity)
    if status:
        query = query.where(Vulnerability.status == status)
    if asset_name:
        query = query.where(Vulnerability.asset_name == asset_name)
    query = query.order_by(Vulnerability.id)
    result = await db.execute(query)
    return result.scalars().all()


@router.get("/{vuln_id}", response_model=VulnerabilityResponse)
async def get_vulnerability(vuln_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Vulnerability).where(Vulnerability.id == vuln_id))
    vuln = result.scalar_one_or_none()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    return vuln


@router.post("/", response_model=VulnerabilityResponse, status_code=201)
async def create_vulnerability(payload: VulnerabilityCreate, db: AsyncSession = Depends(get_db)):
    vuln = Vulnerability(**payload.model_dump())
    db.add(vuln)
    await db.commit()
    await db.refresh(vuln)
    return vuln


@router.patch("/{vuln_id}", response_model=VulnerabilityResponse)
async def update_vulnerability(vuln_id: int, payload: VulnerabilityUpdate, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Vulnerability).where(Vulnerability.id == vuln_id))
    vuln = result.scalar_one_or_none()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    updates = payload.model_dump(exclude_unset=True)
    for field, value in updates.items():
        setattr(vuln, field, value)
    await db.commit()
    await db.refresh(vuln)
    return vuln
