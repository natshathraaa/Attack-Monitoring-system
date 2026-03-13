import asyncio
from urllib.parse import urlparse
import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from ..config import get_settings
from ..models.asset import Asset
from ..models.vulnerability import Vulnerability


def _risk_to_severity(risk_code: str) -> str:
    mapping = {"3": "high", "2": "medium", "1": "low", "0": "low"}
    return mapping.get(str(risk_code), "low")


def _risk_to_score(risk_code: str) -> float:
    mapping = {"3": 8.0, "2": 5.5, "1": 3.0, "0": 2.0}
    return mapping.get(str(risk_code), 2.0)


async def scan_web_target(target: str, db: AsyncSession, scan_session_id: int | None = None) -> dict:
    """Run OWASP ZAP spider + passive alerts and persist findings."""
    settings = get_settings()
    if not settings.ZAP_ENABLED:
        raise RuntimeError("ZAP scanning is disabled. Set ZAP_ENABLED=true in .env")

    parsed = urlparse(target if target.startswith("http") else f"http://{target}")
    base_url = f"{parsed.scheme}://{parsed.netloc or parsed.path}"

    async with httpx.AsyncClient(timeout=30.0) as client:
        spider_start = await client.get(
            f"{settings.ZAP_API_URL}/JSON/spider/action/scan/",
            params={"url": base_url, "apikey": settings.ZAP_API_KEY},
        )
        spider_start.raise_for_status()
        scan_id = spider_start.json().get("scan")

        for _ in range(60):
            status = await client.get(
                f"{settings.ZAP_API_URL}/JSON/spider/view/status/",
                params={"scanId": scan_id, "apikey": settings.ZAP_API_KEY},
            )
            status.raise_for_status()
            if status.json().get("status") == "100":
                break
            await asyncio.sleep(2)

        alerts_resp = await client.get(
            f"{settings.ZAP_API_URL}/JSON/core/view/alerts/",
            params={"baseurl": base_url, "apikey": settings.ZAP_API_KEY},
        )
        alerts_resp.raise_for_status()
        alerts = alerts_resp.json().get("alerts", [])

    host = parsed.hostname or base_url
    existing_asset = await db.execute(select(Asset).where(Asset.ip == host))
    asset = existing_asset.scalar_one_or_none()
    if not asset:
        asset = Asset(name=host, type="Web Application", ip=host, status="Active", discovery_source="zap")
        db.add(asset)
        await db.flush()

    created = 0
    for alert in alerts:
        risk_code = str(alert.get("riskcode", "0"))
        if risk_code == "0":
            continue

        issue = alert.get("name", "ZAP finding")
        existing = await db.execute(
            select(Vulnerability).where(
                Vulnerability.asset_id == asset.id,
                Vulnerability.issue == issue,
                Vulnerability.discovery_source == "zap",
            )
        )
        if existing.scalar_one_or_none():
            continue

        vuln = Vulnerability(
            asset_id=asset.id,
            asset_name=asset.name,
            severity=_risk_to_severity(risk_code),
            issue=issue,
            description=alert.get("description", "No description"),
            remediation=alert.get("solution", "Review ZAP recommendation"),
            zap_alert_ref=str(alert.get("pluginId", "")),
            cvss_score=_risk_to_score(risk_code),
            discovery_source="zap",
            scan_session_id=scan_session_id,
            status="open",
        )
        db.add(vuln)
        created += 1

    await db.commit()
    return {"target": base_url, "alerts_found": len(alerts), "new_vulnerabilities": created}
