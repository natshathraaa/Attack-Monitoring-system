from datetime import datetime, UTC
from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from ..database import get_db
from ..models.asset import Asset
from ..models.vulnerability import Vulnerability
from ..schemas.stats import StatsResponse, RiskDistributionResponse, VulnerabilityTrendsResponse
from ..config import get_settings

router = APIRouter()


def _asset_source_clause(source: str):
    settings = get_settings()
    if not settings.DEMO_VISIBLE:
        return Asset.discovery_source != "demo"
    if source == "demo":
        return Asset.discovery_source == "demo"
    if source == "all":
        return None
    return Asset.discovery_source != "demo"


def _vuln_source_clause(source: str):
    settings = get_settings()
    if not settings.DEMO_VISIBLE:
        return Vulnerability.discovery_source != "demo"
    if source == "demo":
        return Vulnerability.discovery_source == "demo"
    if source == "all":
        return None
    return Vulnerability.discovery_source != "demo"


@router.get("/stats", response_model=StatsResponse)
async def get_stats(
    source: str = Query("real", description="real|demo|all"),
    db: AsyncSession = Depends(get_db),
):
    source_clause = _asset_source_clause(source)
    total_q = select(func.count(Asset.id))
    high_q = select(func.count(Asset.id)).where(Asset.risk >= 7.0)
    medium_q = select(func.count(Asset.id)).where(Asset.risk >= 4.0, Asset.risk < 7.0)
    low_q = select(func.count(Asset.id)).where(Asset.risk < 4.0)

    if source_clause is not None:
        total_q = total_q.where(source_clause)
        high_q = high_q.where(source_clause)
        medium_q = medium_q.where(source_clause)
        low_q = low_q.where(source_clause)

    total = (await db.execute(total_q)).scalar() or 0
    high = (await db.execute(high_q)).scalar() or 0
    medium = (await db.execute(medium_q)).scalar() or 0
    low = (await db.execute(low_q)).scalar() or 0
    return StatsResponse(totalAssets=total, highRisk=high, mediumRisk=medium, lowRisk=low)


@router.get("/risk-distribution", response_model=RiskDistributionResponse)
async def get_risk_distribution(
    source: str = Query("real", description="real|demo|all"),
    db: AsyncSession = Depends(get_db),
):
    source_clause = _vuln_source_clause(source)

    critical_q = select(func.count(Vulnerability.id)).where(Vulnerability.severity == "critical")
    high_q = select(func.count(Vulnerability.id)).where(Vulnerability.severity == "high")
    medium_q = select(func.count(Vulnerability.id)).where(Vulnerability.severity == "medium")
    low_q = select(func.count(Vulnerability.id)).where(Vulnerability.severity == "low")

    if source_clause is not None:
        critical_q = critical_q.where(source_clause)
        high_q = high_q.where(source_clause)
        medium_q = medium_q.where(source_clause)
        low_q = low_q.where(source_clause)

    critical = (await db.execute(critical_q)).scalar() or 0
    high = (await db.execute(high_q)).scalar() or 0
    medium = (await db.execute(medium_q)).scalar() or 0
    low = (await db.execute(low_q)).scalar() or 0
    return RiskDistributionResponse(
        labels=["Critical", "High", "Medium", "Low"],
        data=[critical, high, medium, low],
        colors=["#ff3366", "#ff8c00", "#ffd600", "#00ff88"],
    )


@router.get("/vulnerability-trends", response_model=VulnerabilityTrendsResponse)
async def get_vulnerability_trends(
    source: str = Query("real", description="real|demo|all"),
    db: AsyncSession = Depends(get_db),
):
    month_labels = []
    now = datetime.now(UTC)
    months = []
    for i in range(5, -1, -1):
        y = now.year
        m = now.month - i
        while m <= 0:
            m += 12
            y -= 1
        months.append((y, m))
        month_labels.append(datetime(y, m, 1, tzinfo=UTC).strftime("%b"))

    levels = {"critical": [], "high": [], "medium": [], "low": []}
    source_clause = _vuln_source_clause(source)

    for year, month in months:
        month_expr = func.strftime("%Y-%m", Vulnerability.discovered_at)
        key = f"{year:04d}-{month:02d}"
        for severity in levels:
            query = select(func.count(Vulnerability.id)).where(
                Vulnerability.severity == severity,
                month_expr == key,
            )
            if source_clause is not None:
                query = query.where(source_clause)
            levels[severity].append((await db.execute(query)).scalar() or 0)

    return VulnerabilityTrendsResponse(
        labels=month_labels,
        critical=levels["critical"],
        high=levels["high"],
        medium=levels["medium"],
        low=levels["low"],
    )
