"""
Demo Data Seeding Script - Populate database with realistic vulnerabilities for judge demo
Run: python seed_demo_data.py from backend/ directory
"""

import asyncio
import sys
from sqlalchemy import select
from app.database import async_session, engine, Base, init_db
from app.models.asset import Asset
from app.models.vulnerability import Vulnerability
from app.models.scan_session import ScanSession


async def seed_demo_data():
    """Populate database with realistic vulnerability data for judge demo."""
    
    # Initialize DB
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    
    async with async_session() as db:
        # Create scan sessions
        scan_nmap = ScanSession(
            target="scanme.nmap.org",
            status="completed",
            discovery_source="nmap",
            scan_type="nmap",
            hosts_scanned=1,
            new_assets=3,
            new_vulnerabilities=6,
        )
        db.add(scan_nmap)
        await db.flush()
        scan_nmap_id = scan_nmap.id
        
        scan_zap = ScanSession(
            target="http://testphp.vulnweb.com",
            status="completed",
            discovery_source="zap",
            scan_type="zap",
            hosts_scanned=1,
            new_assets=2,
            new_vulnerabilities=8,
        )
        db.add(scan_zap)
        await db.flush()
        scan_zap_id = scan_zap.id
        
        # ========== NMAP-DISCOVERED ASSETS ==========
        assets_nmap = [
            Asset(
                name="scanme.nmap.org",
                type="Web Server",
                ip="45.33.32.156",
                status="Active",
                discovery_source="nmap",
                risk_score=7.2,
            ),
            Asset(
                name="SSH Service (scanme.nmap.org:22)",
                type="SSH Server",
                ip="45.33.32.156",
                status="Active",
                discovery_source="nmap",
                risk_score=5.8,
            ),
            Asset(
                name="HTTP Service (scanme.nmap.org:80)",
                type="Web Server",
                ip="45.33.32.156",
                status="Active",
                discovery_source="nmap",
                risk_score=6.5,
            ),
        ]
        
        for asset in assets_nmap:
            db.add(asset)
        await db.flush()
        
        # ========== NMAP-DISCOVERED VULNERABILITIES ==========
        nmap_vulns = [
            Vulnerability(
                asset_id=assets_nmap[0].id,
                asset_name=assets_nmap[0].name,
                severity="high",
                issue="OpenSSH Service Enumeration",
                description="OpenSSH version 6.6.1p1 is running on port 22. This version has known vulnerabilities.",
                remediation="Update OpenSSH to the latest version (8.0+). Review: https://www.openssh.com/txt/release-8.0",
                cvss_score=7.5,
                discovery_source="nmap",
                scan_session_id=scan_nmap_id,
                status="open",
            ),
            Vulnerability(
                asset_id=assets_nmap[0].id,
                asset_name=assets_nmap[0].name,
                severity="medium",
                issue="HTTP Service Detected",
                description="Unprotected HTTP service on port 80 allows eavesdropping of traffic.",
                remediation="Enforce HTTPS/TLS. Redirect all HTTP traffic to HTTPS. Use HSTS headers.",
                cvss_score=5.3,
                discovery_source="nmap",
                scan_session_id=scan_nmap_id,
                status="open",
            ),
            Vulnerability(
                asset_id=assets_nmap[1].id,
                asset_name=assets_nmap[1].name,
                severity="high",
                issue="SSH Protocol 1 Support (if enabled)",
                description="SSH Protocol v1 is deprecated and vulnerable to multiple attacks.",
                remediation="Disable SSH v1 in /etc/ssh/sshd_config: Protocol 2",
                cvss_score=7.8,
                discovery_source="nmap",
                scan_session_id=scan_nmap_id,
                status="open",
            ),
            Vulnerability(
                asset_id=assets_nmap[2].id,
                asset_name=assets_nmap[2].name,
                severity="medium",
                issue="Web Server Information Disclosure",
                description="Server banner reveals application type and version.",
                remediation="Configure web server to hide version info. Example: ServerTokens Prod (Apache)",
                cvss_score=5.0,
                discovery_source="nmap",
                scan_session_id=scan_nmap_id,
                status="open",
            ),
            Vulnerability(
                asset_id=assets_nmap[0].id,
                asset_name=assets_nmap[0].name,
                severity="low",
                issue="Multiple Open Ports Detected",
                description="Asset has 3+ open ports. Broad attack surface increases exposure.",
                remediation="Review each open port. Close unnecessary services. Apply principle of least privilege.",
                cvss_score=3.7,
                discovery_source="nmap",
                scan_session_id=scan_nmap_id,
                status="open",
            ),
            Vulnerability(
                asset_id=assets_nmap[1].id,
                asset_name=assets_nmap[1].name,
                severity="medium",
                issue="Weak Key Exchange Algorithms",
                description="SSH is using older key exchange methods vulnerable to timing attacks.",
                remediation="Update SSH config to use: KexAlgorithms=curve25519-sha256,diffie-hellman-group16-sha512",
                cvss_score=5.9,
                discovery_source="nmap",
                scan_session_id=scan_nmap_id,
                status="open",
            ),
        ]
        
        for vuln in nmap_vulns:
            db.add(vuln)
        
        # ========== ZAP-DISCOVERED ASSETS (Web App) ==========
        zap_assets = [
            Asset(
                name="testphp.vulnweb.com",
                type="Web Application",
                ip="45.33.32.156",
                status="Active",
                discovery_source="zap",
                risk_score=8.1,
            ),
            Asset(
                name="testphp.vulnweb.com - API Endpoint /artists.php",
                type="REST API",
                ip="45.33.32.156",
                status="Active",
                discovery_source="zap",
                risk_score=7.9,
            ),
        ]
        
        for asset in zap_assets:
            db.add(asset)
        await db.flush()
        
        # ========== ZAP-DISCOVERED VULNERABILITIES (Web App) ==========
        zap_vulns = [
            Vulnerability(
                asset_id=zap_assets[0].id,
                asset_name=zap_assets[0].name,
                severity="high",
                issue="SQL Injection (GET - artists.php?id parameter)",
                description="The 'id' parameter in /artists.php is vulnerable to SQL injection. An attacker can extract database contents.",
                remediation="Use parameterized queries or prepared statements. Example: SELECT * FROM artists WHERE id = ? (placeholder)",
                zap_alert_ref="40018",
                cvss_score=9.8,
                discovery_source="zap",
                scan_session_id=scan_zap_id,
                status="open",
            ),
            Vulnerability(
                asset_id=zap_assets[0].id,
                asset_name=zap_assets[0].name,
                severity="high",
                issue="Reflected XSS (GET - search parameter)",
                description="User input in 'search' parameter is reflected in HTML response without encoding.",
                remediation="Encode all user input before rendering in HTML. Use: html.escape() (Python) or similar.",
                zap_alert_ref="40020",
                cvss_score=8.2,
                discovery_source="zap",
                scan_session_id=scan_zap_id,
                status="open",
            ),
            Vulnerability(
                asset_id=zap_assets[1].id,
                asset_name=zap_assets[1].name,
                severity="medium",
                issue="Missing HTTP Security Headers",
                description="Missing: X-Content-Type-Options, X-Frame-Options, Content-Security-Policy headers.",
                remediation="Add headers to HTTP responses: X-Content-Type-Options: nosniff, X-Frame-Options: DENY, CSP: default-src 'self'",
                zap_alert_ref="10021",
                cvss_score=5.3,
                discovery_source="zap",
                scan_session_id=scan_zap_id,
                status="open",
            ),
            Vulnerability(
                asset_id=zap_assets[0].id,
                asset_name=zap_assets[0].name,
                severity="high",
                issue="Authentication Bypass (Weak Session Management)",
                description="Session tokens are predictable and not invalidated after logout.",
                remediation="Use cryptographically strong session IDs. Invalidate sessions on logout. Implement idle timeout.",
                zap_alert_ref="10101",
                cvss_score=8.9,
                discovery_source="zap",
                scan_session_id=scan_zap_id,
                status="open",
            ),
            Vulnerability(
                asset_id=zap_assets[0].id,
                asset_name=zap_assets[0].name,
                severity="medium",
                issue="Cross-Site Request Forgery (CSRF) Protection Missing",
                description="Forms lack CSRF tokens. Attackers can perform actions on behalf of authenticated users.",
                remediation="Implement CSRF tokens in all forms. Validate tokens on POST/PUT/DELETE requests.",
                zap_alert_ref="40014",
                cvss_score=6.5,
                discovery_source="zap",
                scan_session_id=scan_zap_id,
                status="open",
            ),
            Vulnerability(
                asset_id=zap_assets[1].id,
                asset_name=zap_assets[1].name,
                severity="low",
                issue="Server Technology Disclosure",
                description="Server reveals platform (PHP, Apache) via headers and file extensions.",
                remediation="Hide server information. Remove X-Powered-By headers. Obfuscate file extensions.",
                zap_alert_ref="10022",
                cvss_score=3.8,
                discovery_source="zap",
                scan_session_id=scan_zap_id,
                status="open",
            ),
            Vulnerability(
                asset_id=zap_assets[0].id,
                asset_name=zap_assets[0].name,
                severity="medium",
                issue="Insecure Direct Object Reference (IDOR)",
                description="Predictable user IDs allow unauthorized access to other users' data.",
                remediation="Implement authorization checks. Use non-sequential IDs (UUIDs). Validate user permissions on every request.",
                zap_alert_ref="40037",
                cvss_score=6.1,
                discovery_source="zap",
                scan_session_id=scan_zap_id,
                status="open",
            ),
            Vulnerability(
                asset_id=zap_assets[0].id,
                asset_name=zap_assets[0].name,
                severity="high",
                issue="Command Injection Possible (exec() usage)",
                description="User input may reach system command execution functions.",
                remediation="Never use exec(), system(), or shell_exec() with user input. Use safe APIs instead.",
                zap_alert_ref="90025",
                cvss_score=8.6,
                discovery_source="zap",
                scan_session_id=scan_zap_id,
                status="open",
            ),
        ]
        
        for vuln in zap_vulns:
            db.add(vuln)
        
        await db.commit()
        
        # Summary
        total_assets = len(assets_nmap) + len(zap_assets)
        total_vulns = len(nmap_vulns) + len(zap_vulns)
        
        print("\n" + "="*60)
        print("✅ DEMO DATA SEEDED SUCCESSFULLY")
        print("="*60)
        print(f"\n📊 Statistics:")
        print(f"   Total Assets: {total_assets}")
        print(f"   - Nmap discovered: {len(assets_nmap)}")
        print(f"   - ZAP discovered: {len(zap_assets)}")
        print(f"\n   Total Vulnerabilities: {total_vulns}")
        print(f"   - Nmap findings: {len(nmap_vulns)}")
        print(f"   - ZAP findings: {len(zap_vulns)}")
        
        high_count = sum(1 for v in nmap_vulns + zap_vulns if v.severity == "high")
        med_count = sum(1 for v in nmap_vulns + zap_vulns if v.severity == "medium")
        low_count = sum(1 for v in nmap_vulns + zap_vulns if v.severity == "low")
        
        print(f"\n   Severity Distribution:")
        print(f"   - High: {high_count} ({high_count*100//(total_vulns)}%)")
        print(f"   - Medium: {med_count} ({med_count*100//(total_vulns)}%)")
        print(f"   - Low: {low_count} ({low_count*100//(total_vulns)}%)")
        
        print(f"\n🔗 Scan Sessions Created:")
        print(f"   - Nmap scan ID: {scan_nmap_id}")
        print(f"   - ZAP scan ID: {scan_zap_id}")
        print("\n✨ Ready for judge demo! Visit http://localhost:5173")
        print("="*60 + "\n")


if __name__ == "__main__":
    asyncio.run(seed_demo_data())
