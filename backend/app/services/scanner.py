import nmap
import asyncio
import os
import shutil
from datetime import datetime, UTC
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from ..models.asset import Asset
from ..models.vulnerability import Vulnerability
from ..models.alert import Alert
from ..models.scan_session import ScanSession
from ..services.zap_scanner import scan_web_target
from ..websocket.events import (
    emit_new_alert,
    emit_scan_started,
    emit_asset_discovered,
    emit_scan_complete,
)

# Known risky ports and what vulnerability they suggest
RISKY_PORTS = {
    21: ("FTP Service Exposed", "FTP transmits credentials in cleartext. Disable FTP or enforce FTPS.", "high"),
    22: ("SSH Port Exposed", "Ensure SSH uses key-based auth only, disable root login, and restrict IPs.", "medium"),
    23: ("Telnet Service Open", "Telnet is unencrypted. Disable immediately and replace with SSH.", "critical"),
    80: ("HTTP (Unencrypted) Exposed", "Redirect all HTTP traffic to HTTPS. Install a valid SSL certificate.", "low"),
    443: ("HTTPS Service", "Verify TLS version is 1.2+. Disable SSLv3 and TLS 1.0/1.1.", "low"),
    3306: ("MySQL Port Exposed", "Database port exposed to network. Restrict access via firewall to trusted IPs only.", "critical"),
    5432: ("PostgreSQL Port Exposed", "Database port exposed. Restrict access via firewall to application servers only.", "critical"),
    8080: ("HTTP Alternate Port Open", "Debug/alternate HTTP port is publicly accessible. Close if not needed.", "high"),
    8443: ("HTTPS Alternate Port Open", "Alternate HTTPS port exposed. Verify this is intentional and properly secured.", "medium"),
    27017: ("MongoDB Port Exposed", "MongoDB exposed — check if authentication is enabled and restrict network access.", "critical"),
    6379: ("Redis Port Exposed", "Redis often runs without auth. Restrict access and enable requirepass.", "critical"),
    9200: ("Elasticsearch Exposed", "Elasticsearch may have no auth. Restrict to internal network immediately.", "critical"),
}


def _resolve_nmap_path() -> tuple[str, ...]:
    """Return candidate nmap binary paths for environments where PATH is incomplete."""
    candidates = []
    which = shutil.which("nmap")
    if which:
        candidates.append(which)

    candidates.extend([
        r"C:\Program Files (x86)\Nmap\nmap.exe",
        r"C:\Program Files\Nmap\nmap.exe",
    ])

    env_path = os.getenv("NMAP_PATH")
    if env_path:
        candidates.insert(0, env_path)

    unique = []
    for path in candidates:
        if path and path not in unique:
            unique.append(path)
    return tuple(unique)


def _run_scan(target: str, ports: str) -> dict:
    """Run nmap scan synchronously (runs in thread pool)."""
    scanner = nmap.PortScanner(nmap_search_path=_resolve_nmap_path())
    scanner.scan(target, ports, arguments="-sV --open -T4")
    return scanner


async def scan_target(
    target: str,
    db: AsyncSession,
    scan_session_id: int | None = None,
    scan_type: str = "nmap",
) -> dict:
    """
    Scan target IP/hostname, save discovered assets + vulnerabilities to DB,
    and create alerts for critical findings.
    """
    ports = "21,22,23,25,53,80,443,3306,5432,6379,8080,8443,9200,27017"

    if scan_session_id is not None:
        session_result = await db.execute(select(ScanSession).where(ScanSession.id == scan_session_id))
        scan_session = session_result.scalar_one_or_none()
    else:
        scan_session = None

    if scan_session is None:
        scan_session = ScanSession(target=target, status="running", discovery_source="nmap")
        db.add(scan_session)
        await db.flush()

    await emit_scan_started({
        "scan_session_id": scan_session.id,
        "target": target,
        "status": "running",
        "scan_type": scan_type,
    })

    if scan_type == "zap":
        zap_results = await scan_web_target(target, db, scan_session.id)
        scan_session.status = "completed"
        scan_session.completed_at = datetime.now(UTC)
        scan_session.new_vulnerabilities = zap_results["new_vulnerabilities"]
        await db.commit()
        results = {
            "scan_session_id": scan_session.id,
            "target": target,
            "hosts_scanned": 0,
            "new_assets": [],
            "new_vulnerabilities": [f"ZAP findings: {zap_results['new_vulnerabilities']}"] if zap_results["new_vulnerabilities"] else [],
            "new_alerts": [],
            "status": "complete",
        }
        await emit_scan_complete(results)
        return results

    # Run blocking nmap scan in thread pool to avoid blocking the event loop
    loop = asyncio.get_event_loop()
    scanner = await loop.run_in_executor(None, _run_scan, target, ports)

    new_assets = []
    new_vulns = []
    new_alerts = []

    hosts = scanner.all_hosts()

    for host in hosts:
        hostname = None
        try:
            hostname = scanner[host].hostname()
        except Exception:
            pass
        asset_name = hostname or host

        # Check if asset already in DB
        existing = await db.execute(select(Asset).where(Asset.ip == host))
        asset = existing.scalar_one_or_none()

        if not asset:
            asset = Asset(
                name=asset_name,
                type="Discovered",
                ip=host,
                risk=0.0,
                status="Active" if scanner[host].state() == "up" else "Inactive",
                discovery_source="nmap",
                last_seen_at=datetime.now(UTC),
                last_scanned=datetime.now(UTC),
            )
            db.add(asset)
            await db.flush()  # get the ID

            alert = Alert(
                message=f"New asset discovered: {asset_name} ({host})",
                type="info",
            )
            db.add(alert)
            new_assets.append(asset_name)
            await emit_new_alert({
                "message": alert.message,
                "type": alert.type,
            })
        else:
            asset.status = "Active" if scanner[host].state() == "up" else "Inactive"
            asset.last_seen_at = datetime.now(UTC)
            asset.last_scanned = datetime.now(UTC)
            if asset.discovery_source == "demo":
                asset.discovery_source = "nmap"

        await emit_asset_discovered({
            "id": asset.id,
            "name": asset.name,
            "ip": asset.ip,
            "risk": asset.risk,
            "status": asset.status,
            "discovery_source": asset.discovery_source,
            "scan_session_id": scan_session.id,
        })

        # Scan open ports and create vulnerabilities
        open_ports = []
        try:
            tcp_ports = scanner[host].get("tcp", {})
            open_ports = [p for p, info in tcp_ports.items() if info.get("state") == "open"]
        except Exception:
            pass

        risk_score = 0.0
        for port in open_ports:
            if port in RISKY_PORTS:
                issue, remediation, severity = RISKY_PORTS[port]
                service_info = ""
                try:
                    service_info = scanner[host]["tcp"][port].get("product", "")
                    version_info = scanner[host]["tcp"][port].get("version", "")
                    if service_info or version_info:
                        service_info = f" ({service_info} {version_info})".strip()
                except Exception:
                    pass

                # Check if vulnerability already recorded
                existing_vuln = await db.execute(
                    select(Vulnerability).where(
                        Vulnerability.asset_id == asset.id,
                        Vulnerability.issue == f"{issue} (Port {port}{service_info})",
                        Vulnerability.discovery_source == "nmap",
                    )
                )
                if not existing_vuln.scalar_one_or_none():
                    severity_scores = {"critical": 9.0, "high": 7.0, "medium": 5.0, "low": 2.0}
                    vuln = Vulnerability(
                        asset_id=asset.id,
                        asset_name=asset_name,
                        severity=severity,
                        issue=f"{issue} (Port {port}{service_info})",
                        description=f"Port {port} is open and accessible on {asset_name} ({host}). This may expose the service to unauthorized access.",
                        remediation=remediation,
                        cvss_score=severity_scores.get(severity),
                        discovery_source="nmap",
                        scan_session_id=scan_session.id,
                        status="open",
                    )
                    db.add(vuln)
                    new_vulns.append(issue)

                    # Create alert for critical/high findings
                    if severity in ("critical", "high"):
                        alert = Alert(
                            message=f"{severity.capitalize()} finding on {asset_name}: {issue}",
                            type="critical" if severity == "critical" else "warning",
                        )
                        db.add(alert)
                        new_alerts.append(issue)
                        await emit_new_alert({
                            "message": alert.message,
                            "type": alert.type,
                            "scan_session_id": scan_session.id,
                        })

                # Update risk score (take highest severity port)
                severity_scores = {"critical": 9.0, "high": 7.0, "medium": 5.0, "low": 2.0}
                risk_score = max(risk_score, severity_scores.get(severity, 0))

        # Update asset risk score
        if risk_score > 0:
            asset.risk = risk_score

    scan_session.status = "completed"
    scan_session.completed_at = datetime.now(UTC)
    scan_session.hosts_scanned = len(hosts)
    scan_session.new_assets = len(new_assets)
    scan_session.new_vulnerabilities = len(new_vulns)

    await db.commit()

    results = {
        "scan_session_id": scan_session.id,
        "target": target,
        "hosts_scanned": len(hosts),
        "new_assets": new_assets,
        "new_vulnerabilities": new_vulns,
        "new_alerts": new_alerts,
        "status": "complete",
    }

    if scan_type == "both":
        web_targets = []
        for host in hosts:
            try:
                tcp_ports = scanner[host].get("tcp", {})
                if 80 in tcp_ports and tcp_ports[80].get("state") == "open":
                    web_targets.append(f"http://{host}")
                if 443 in tcp_ports and tcp_ports[443].get("state") == "open":
                    web_targets.append(f"https://{host}")
                if 8080 in tcp_ports and tcp_ports[8080].get("state") == "open":
                    web_targets.append(f"http://{host}:8080")
                if 8443 in tcp_ports and tcp_ports[8443].get("state") == "open":
                    web_targets.append(f"https://{host}:8443")
            except Exception:
                continue

        for url in dict.fromkeys(web_targets):
            try:
                zap_results = await scan_web_target(url, db, scan_session.id)
                if zap_results["new_vulnerabilities"]:
                    results["new_vulnerabilities"].append(f"ZAP findings on {url}: {zap_results['new_vulnerabilities']}")
            except Exception as zap_error:
                results["new_alerts"].append(f"ZAP skipped for {url}: {zap_error}")

    await emit_scan_complete(results)
    return results
