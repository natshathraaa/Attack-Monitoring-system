"""
Seed the database with initial data matching the frontend mockData.js.
Run: python -m app.seed (from backend/ directory)
"""

import asyncio
from .database import engine, async_session, Base
from .models.asset import Asset
from .models.vulnerability import Vulnerability
from .models.alert import Alert
from .models.attack_graph import AttackGraphNode, AttackGraphEdge
from .models.mitre import MitreTechnique, MitreAssetMapping
from .models.user import User
from passlib.context import CryptContext

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


async def seed():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)

    async with async_session() as db:
        # ── Assets ──
        assets = [
            Asset(id=1, name="web.demo.local", type="Web Server", ip="10.0.1.10", risk=7.1, status="Active"),
            Asset(id=2, name="api.demo.local", type="API Gateway", ip="10.0.1.20", risk=8.7, status="Active"),
            Asset(id=3, name="db.demo.local", type="Database", ip="10.0.1.50", risk=9.3, status="Active"),
            Asset(id=4, name="cdn.demo.local", type="CDN Node", ip="10.0.2.10", risk=4.2, status="Active"),
            Asset(id=5, name="mail.demo.local", type="Mail Server", ip="10.0.2.20", risk=5.8, status="Active"),
            Asset(id=6, name="auth.demo.local", type="Auth Service", ip="10.0.1.30", risk=6.5, status="Active"),
            Asset(id=7, name="proxy.demo.local", type="Reverse Proxy", ip="10.0.1.5", risk=3.2, status="Inactive"),
            Asset(id=8, name="storage.demo.local", type="Object Storage", ip="10.0.3.10", risk=2.1, status="Active"),
        ]
        db.add_all(assets)

        # ── Vulnerabilities ──
        vulns = [
            Vulnerability(id=1, asset_id=2, asset_name="api.demo.local", severity="critical",
                          issue="SQL Injection in /api/query",
                          description="Unsanitized user input allows arbitrary SQL execution via the query parameter.",
                          remediation="Use parameterized queries or prepared statements. Implement input validation and WAF rules to block SQL injection patterns. Apply the principle of least privilege to database accounts."),
            Vulnerability(id=2, asset_id=3, asset_name="db.demo.local", severity="critical",
                          issue="Default Credentials Active",
                          description="Database server is using factory-default admin credentials.",
                          remediation="Immediately rotate all default credentials. Enforce strong password policy (min 16 chars, mixed case, symbols). Enable multi-factor authentication and audit all access logs for unauthorized use."),
            Vulnerability(id=3, asset_id=4, asset_name="cdn.demo.local", severity="high",
                          issue="Open Port 8080 Exposed",
                          description="Debug port 8080 is open and accessible from the external network.",
                          remediation="Close port 8080 through firewall rules. If the port is needed for internal use, restrict access via ACLs. Implement port knocking or VPN-only access for management interfaces."),
            Vulnerability(id=4, asset_id=6, asset_name="auth.demo.local", severity="high",
                          issue="Weak Password Policy",
                          description="The authentication service permits passwords shorter than 8 characters with no complexity rules.",
                          remediation="Enforce minimum 12-character passwords with uppercase, lowercase, digits, and symbols. Implement account lockout after 5 failed attempts. Add breached-password checks via HaveIBeenPwned API."),
            Vulnerability(id=5, asset_id=3, asset_name="db.demo.local", severity="medium",
                          issue="Outdated TLS 1.1",
                          description="Server supports deprecated TLS 1.1 protocol which has known security weaknesses.",
                          remediation="Disable TLS 1.0 and 1.1. Configure server to only accept TLS 1.2+ with strong cipher suites (AES-256-GCM). Update SSL certificates and test with SSL Labs scanner."),
            Vulnerability(id=6, asset_id=5, asset_name="mail.demo.local", severity="medium",
                          issue="Missing SPF Record",
                          description="No SPF DNS record configured, allowing email spoofing of the domain.",
                          remediation="Add SPF TXT record to DNS: 'v=spf1 include:_spf.google.com ~all'. Also implement DKIM signing and DMARC policy (p=quarantine) for full email authentication."),
            Vulnerability(id=7, asset_id=7, asset_name="proxy.demo.local", severity="high",
                          issue="Broken Access Control",
                          description="Path traversal vulnerability allows unauthorized access to internal endpoints.",
                          remediation="Implement strict URL validation and path canonicalization. Use allowlist-based access control for all routes. Deploy a reverse proxy WAF rule to detect path traversal patterns (../ sequences)."),
            Vulnerability(id=8, asset_id=1, asset_name="web.demo.local", severity="low",
                          issue="Verbose Error Messages",
                          description="Stack traces and debug information are exposed in HTTP 500 responses.",
                          remediation="Disable debug mode in production. Configure custom error pages that show generic messages. Log detailed errors server-side only and set up centralized log monitoring."),
        ]
        db.add_all(vulns)

        # ── Alerts ──
        alerts = [
            Alert(id=1, message="Critical vulnerability detected on api.demo.local", type="critical"),
            Alert(id=2, message="Port scan detected from 203.0.113.45", type="warning"),
            Alert(id=3, message="New asset discovered: storage.demo.local", type="info"),
            Alert(id=4, message="Brute force attempt on auth.demo.local", type="critical"),
            Alert(id=5, message="SSL certificate expiring in 7 days", type="warning"),
            Alert(id=6, message="Asset proxy.demo.local went offline", type="info"),
            Alert(id=7, message="New vulnerability found: CVE-2024-1234", type="critical"),
            Alert(id=8, message="Patch available for web.demo.local", type="info"),
        ]
        db.add_all(alerts)

        # ── Attack Graph ──
        nodes = [
            AttackGraphNode(node_id="internet", label="Internet", risk="entry"),
            AttackGraphNode(node_id="firewall", label="Firewall", risk="low"),
            AttackGraphNode(node_id="web", label="Web Server", risk="high"),
            AttackGraphNode(node_id="api", label="API Gateway", risk="critical"),
            AttackGraphNode(node_id="auth", label="Auth Service", risk="medium"),
            AttackGraphNode(node_id="db", label="Database", risk="critical"),
            AttackGraphNode(node_id="storage", label="Storage", risk="low"),
        ]
        db.add_all(nodes)

        edges = [
            AttackGraphEdge(source_id="internet", target_id="firewall"),
            AttackGraphEdge(source_id="firewall", target_id="web"),
            AttackGraphEdge(source_id="firewall", target_id="api"),
            AttackGraphEdge(source_id="web", target_id="api"),
            AttackGraphEdge(source_id="api", target_id="auth"),
            AttackGraphEdge(source_id="api", target_id="db"),
            AttackGraphEdge(source_id="auth", target_id="db"),
            AttackGraphEdge(source_id="db", target_id="storage"),
        ]
        db.add_all(edges)

        # ── MITRE Techniques ──
        techniques = [
            MitreTechnique(technique_id="T1190", name="Exploit Public-Facing Application", tactic="Initial Access", severity="critical"),
            MitreTechnique(technique_id="T1133", name="External Remote Services", tactic="Initial Access", severity="high"),
            MitreTechnique(technique_id="T1566", name="Phishing", tactic="Initial Access", severity="high"),
            MitreTechnique(technique_id="T1078", name="Valid Accounts", tactic="Initial Access", severity="critical"),
            MitreTechnique(technique_id="T1059", name="Command and Scripting Interpreter", tactic="Execution", severity="high"),
            MitreTechnique(technique_id="T1203", name="Exploitation for Client Execution", tactic="Execution", severity="critical"),
            MitreTechnique(technique_id="T1053", name="Scheduled Task/Job", tactic="Persistence", severity="medium"),
            MitreTechnique(technique_id="T1505", name="Server Software Component", tactic="Persistence", severity="high"),
            MitreTechnique(technique_id="T1068", name="Exploitation for Privilege Escalation", tactic="Privilege Escalation", severity="critical"),
            MitreTechnique(technique_id="T1548", name="Abuse Elevation Control Mechanism", tactic="Privilege Escalation", severity="high"),
            MitreTechnique(technique_id="T1070", name="Indicator Removal", tactic="Defense Evasion", severity="medium"),
            MitreTechnique(technique_id="T1036", name="Masquerading", tactic="Defense Evasion", severity="medium"),
            MitreTechnique(technique_id="T1003", name="OS Credential Dumping", tactic="Credential Access", severity="critical"),
            MitreTechnique(technique_id="T1110", name="Brute Force", tactic="Credential Access", severity="high"),
            MitreTechnique(technique_id="T1558", name="Steal or Forge Kerberos Tickets", tactic="Credential Access", severity="high"),
            MitreTechnique(technique_id="T1046", name="Network Service Discovery", tactic="Discovery", severity="medium"),
            MitreTechnique(technique_id="T1082", name="System Information Discovery", tactic="Discovery", severity="low"),
            MitreTechnique(technique_id="T1021", name="Remote Services", tactic="Lateral Movement", severity="high"),
            MitreTechnique(technique_id="T1570", name="Lateral Tool Transfer", tactic="Lateral Movement", severity="medium"),
            MitreTechnique(technique_id="T1005", name="Data from Local System", tactic="Collection", severity="medium"),
            MitreTechnique(technique_id="T1041", name="Exfiltration Over C2 Channel", tactic="Exfiltration", severity="critical"),
            MitreTechnique(technique_id="T1486", name="Data Encrypted for Impact", tactic="Impact", severity="critical"),
        ]
        db.add_all(techniques)

        # ── MITRE Asset Mappings ──
        mappings = [
            MitreAssetMapping(technique_id="T1190", asset_name="api.demo.local"),
            MitreAssetMapping(technique_id="T1190", asset_name="web.demo.local"),
            MitreAssetMapping(technique_id="T1133", asset_name="proxy.demo.local"),
            MitreAssetMapping(technique_id="T1566", asset_name="mail.demo.local"),
            MitreAssetMapping(technique_id="T1078", asset_name="auth.demo.local"),
            MitreAssetMapping(technique_id="T1078", asset_name="db.demo.local"),
            MitreAssetMapping(technique_id="T1059", asset_name="api.demo.local"),
            MitreAssetMapping(technique_id="T1059", asset_name="web.demo.local"),
            MitreAssetMapping(technique_id="T1203", asset_name="web.demo.local"),
            MitreAssetMapping(technique_id="T1053", asset_name="web.demo.local"),
            MitreAssetMapping(technique_id="T1505", asset_name="api.demo.local"),
            MitreAssetMapping(technique_id="T1505", asset_name="web.demo.local"),
            MitreAssetMapping(technique_id="T1068", asset_name="api.demo.local"),
            MitreAssetMapping(technique_id="T1548", asset_name="auth.demo.local"),
            MitreAssetMapping(technique_id="T1070", asset_name="web.demo.local"),
            MitreAssetMapping(technique_id="T1036", asset_name="proxy.demo.local"),
            MitreAssetMapping(technique_id="T1003", asset_name="auth.demo.local"),
            MitreAssetMapping(technique_id="T1003", asset_name="db.demo.local"),
            MitreAssetMapping(technique_id="T1110", asset_name="auth.demo.local"),
            MitreAssetMapping(technique_id="T1558", asset_name="auth.demo.local"),
            MitreAssetMapping(technique_id="T1046", asset_name="cdn.demo.local"),
            MitreAssetMapping(technique_id="T1046", asset_name="proxy.demo.local"),
            MitreAssetMapping(technique_id="T1082", asset_name="web.demo.local"),
            MitreAssetMapping(technique_id="T1021", asset_name="db.demo.local"),
            MitreAssetMapping(technique_id="T1021", asset_name="api.demo.local"),
            MitreAssetMapping(technique_id="T1570", asset_name="api.demo.local"),
            MitreAssetMapping(technique_id="T1005", asset_name="db.demo.local"),
            MitreAssetMapping(technique_id="T1005", asset_name="storage.demo.local"),
            MitreAssetMapping(technique_id="T1041", asset_name="db.demo.local"),
            MitreAssetMapping(technique_id="T1041", asset_name="storage.demo.local"),
            MitreAssetMapping(technique_id="T1486", asset_name="db.demo.local"),
            MitreAssetMapping(technique_id="T1486", asset_name="storage.demo.local"),
        ]
        db.add_all(mappings)

        # ── Default User ──
        user = User(
            username="analyst",
            password_hash=pwd_context.hash("attacklens2026"),
            role="analyst",
            team="SOC Team",
        )
        db.add(user)

        await db.commit()
        print("Database seeded successfully!")
        print("  - 8 assets")
        print("  - 8 vulnerabilities")
        print("  - 8 alerts")
        print("  - 7 attack graph nodes + 8 edges")
        print("  - 22 MITRE techniques + 32 asset mappings")
        print("  - 1 user (analyst / attacklens2026)")


if __name__ == "__main__":
    asyncio.run(seed())
