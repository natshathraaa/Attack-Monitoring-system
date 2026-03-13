from fastapi import APIRouter, Depends, HTTPException, Query, BackgroundTasks
from datetime import datetime
import ipaddress
from urllib.parse import urlparse
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from ..database import get_db, async_session
from ..models.asset import Asset
from ..models.scan_session import ScanSession
from ..schemas.asset import AssetCreate, AssetUpdate, AssetResponse
from pydantic import BaseModel
from ..config import get_settings

router = APIRouter()


class ScanRequest(BaseModel):
    target: str
    scan_type: str = "nmap"
    approval_id: str | None = None


class ScanResponse(BaseModel):
    scan_session_id: int | None = None
    target: str
    status: str
    message: str


class ScanSessionResponse(BaseModel):
    id: int
    target: str
    status: str
    scan_type: str | None = None
    discovery_source: str
    approval_id: str | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None
    hosts_scanned: int
    new_assets: int
    new_vulnerabilities: int
    error_message: str | None = None

    model_config = {"from_attributes": True}


async def _background_scan(target: str, scan_session_id: int):
    """Run scan in background so the API returns immediately."""
    try:
        from ..services.scanner import scan_target
        async with async_session() as db:
            result = await db.execute(select(ScanSession).where(ScanSession.id == scan_session_id))
            session = result.scalar_one_or_none()
            scan_type = session.scan_type if session else "nmap"
            await scan_target(target, db, scan_session_id=scan_session_id, scan_type=scan_type)
    except Exception as e:
        async with async_session() as db:
            result = await db.execute(select(ScanSession).where(ScanSession.id == scan_session_id))
            session = result.scalar_one_or_none()
            if session:
                session.status = "failed"
                session.error_message = str(e)
                await db.commit()
        print(f"Scan error for {target}: {e}")


def _apply_source_filter(query, source: str):
    settings = get_settings()
    if not settings.DEMO_VISIBLE:
        return query.where(Asset.discovery_source != "demo")
    if source == "all":
        return query
    if source == "demo":
        return query.where(Asset.discovery_source == "demo")
    return query.where(Asset.discovery_source != "demo")


def _is_allowed_target(target: str) -> bool:
    settings = get_settings()
    if not settings.ENFORCE_SCAN_ALLOWLIST:
        return True

    allowed_raw = [x.strip() for x in settings.SCAN_ALLOWED_TARGETS.split(",") if x.strip()]
    if not allowed_raw:
        return False

    parsed = urlparse(target if target.startswith("http") else f"http://{target}")
    host = parsed.hostname or target

    try:
        ip = ipaddress.ip_address(host)
        for entry in allowed_raw:
            try:
                net = ipaddress.ip_network(entry, strict=False)
                if ip in net:
                    return True
            except ValueError:
                continue
        return False
    except ValueError:
        return host in allowed_raw


@router.get("/", response_model=list[AssetResponse])
async def list_assets(
    status: str | None = Query(None, description="Filter by status: Active or Inactive"),
    min_risk: float | None = Query(None, description="Minimum risk score"),
    source: str = Query("real", description="real|demo|all"),
    db: AsyncSession = Depends(get_db),
):
    query = _apply_source_filter(select(Asset), source)
    if status:
        query = query.where(Asset.status == status)
    if min_risk is not None:
        query = query.where(Asset.risk >= min_risk)
    query = query.order_by(Asset.risk.desc())
    result = await db.execute(query)
    return result.scalars().all()


@router.get("/{asset_id}", response_model=AssetResponse)
async def get_asset(asset_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Asset).where(Asset.id == asset_id))
    asset = result.scalar_one_or_none()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    return asset


@router.post("/", response_model=AssetResponse, status_code=201)
async def create_asset(payload: AssetCreate, db: AsyncSession = Depends(get_db)):
    asset = Asset(**payload.model_dump())
    db.add(asset)
    await db.commit()
    await db.refresh(asset)
    return asset


@router.patch("/{asset_id}", response_model=AssetResponse)
async def update_asset(asset_id: int, payload: AssetUpdate, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Asset).where(Asset.id == asset_id))
    asset = result.scalar_one_or_none()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    updates = payload.model_dump(exclude_unset=True)
    for field, value in updates.items():
        setattr(asset, field, value)
    await db.commit()
    await db.refresh(asset)
    return asset


@router.delete("/{asset_id}", status_code=204)
async def delete_asset(asset_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Asset).where(Asset.id == asset_id))
    asset = result.scalar_one_or_none()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    await db.delete(asset)
    await db.commit()


@router.post("/scan", response_model=ScanResponse)
async def trigger_scan(payload: ScanRequest, background_tasks: BackgroundTasks, db: AsyncSession = Depends(get_db)):
    """
    Trigger a network scan on a target IP or hostname.
    The scan runs in the background — poll GET /assets to see new discoveries.
    Requires nmap installed on the system.
    """
    target = payload.target.strip()
    if not target:
        raise HTTPException(status_code=400, detail="Target IP or hostname is required")
    scan_type = payload.scan_type.lower().strip()
    if scan_type not in ("nmap", "zap", "both"):
        raise HTTPException(status_code=400, detail="scan_type must be one of: nmap, zap, both")
    if not _is_allowed_target(target):
        raise HTTPException(status_code=403, detail="Target is not in allowed scan targets")

    session = ScanSession(
        target=target,
        status="running",
        scan_type=scan_type,
        discovery_source="zap" if scan_type == "zap" else "nmap",
        approval_id=payload.approval_id,
    )
    db.add(session)
    await db.commit()
    await db.refresh(session)

    background_tasks.add_task(_background_scan, target, session.id)
    return ScanResponse(
        scan_session_id=session.id,
        target=target,
        status="scanning",
        message=f"{scan_type.upper()} scan started for {target}. New assets and vulnerabilities will appear in the dashboard as they are discovered.",
    )


@router.get("/scan/sessions", response_model=list[ScanSessionResponse])
async def list_scan_sessions(limit: int = Query(20, ge=1, le=200), db: AsyncSession = Depends(get_db)):
    query = select(ScanSession).order_by(ScanSession.id.desc()).limit(limit)
    result = await db.execute(query)
    return result.scalars().all()


@router.get("/scan/sessions/{scan_session_id}", response_model=ScanSessionResponse)
async def get_scan_session(scan_session_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(ScanSession).where(ScanSession.id == scan_session_id))
    session = result.scalar_one_or_none()
    if not session:
        raise HTTPException(status_code=404, detail="Scan session not found")
    return session
