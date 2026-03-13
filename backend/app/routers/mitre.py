from collections import defaultdict
from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from ..database import get_db
from ..models.mitre import MitreTechnique, MitreAssetMapping
from ..models.vulnerability import Vulnerability
from ..schemas.mitre import MitreTechniqueResponse, MitreFrameworkResponse
from ..config import get_settings

router = APIRouter()

TACTICS = [
    "Initial Access", "Execution", "Persistence", "Privilege Escalation",
    "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
    "Collection", "Exfiltration", "Impact",
]

VULN_TO_TECHNIQUES = {
    "sql injection": ["T1190", "T1059", "T1505"],
    "default credentials": ["T1078", "T1110"],
    "weak password": ["T1110", "T1078"],
    "telnet": ["T1021"],
    "open port": ["T1046"],
    "outdated tls": ["T1190"],
    "broken access control": ["T1190", "T1068"],
}


@router.get("/framework", response_model=MitreFrameworkResponse)
async def get_mitre_framework(
    source: str = Query("real", description="real|demo|all"),
    db: AsyncSession = Depends(get_db),
):
    settings = get_settings()
    techniques_result = await db.execute(select(MitreTechnique))
    techniques = techniques_result.scalars().all()
    technique_map = {t.technique_id: t for t in techniques}

    asset_by_technique: dict[str, set[str]] = defaultdict(set)

    # Existing static mappings remain available for demo mode.
    mappings_result = await db.execute(select(MitreAssetMapping))
    for mapping in mappings_result.scalars().all():
        if not settings.DEMO_VISIBLE and mapping.asset_name.endswith(".demo.local"):
            continue
        if settings.DEMO_VISIBLE and source == "real" and mapping.asset_name.endswith(".demo.local"):
            continue
        if settings.DEMO_VISIBLE and source == "demo" and not mapping.asset_name.endswith(".demo.local"):
            continue
        asset_by_technique[mapping.technique_id].add(mapping.asset_name)

    # Dynamic inference from vulnerability text for real and all modes.
    if (not settings.DEMO_VISIBLE) or source in ("real", "all"):
        vuln_query = select(Vulnerability)
        if (not settings.DEMO_VISIBLE) or source == "real":
            vuln_query = vuln_query.where(Vulnerability.discovery_source != "demo")
        vulns = (await db.execute(vuln_query)).scalars().all()
        for vuln in vulns:
            issue_lower = vuln.issue.lower()
            for keyword, technique_ids in VULN_TO_TECHNIQUES.items():
                if keyword in issue_lower:
                    for tid in technique_ids:
                        if tid in technique_map:
                            asset_by_technique[tid].add(vuln.asset_name)

    response_techniques = []
    for tech in technique_map.values():
        assets = sorted(asset_by_technique.get(tech.technique_id, set()))
        if not assets and source == "real":
            continue
        response_techniques.append(
            MitreTechniqueResponse(
                id=tech.technique_id,
                name=tech.name,
                tactic=tech.tactic,
                assets=assets,
                severity=tech.severity,
            )
        )

    return MitreFrameworkResponse(tactics=TACTICS, techniques=response_techniques)
