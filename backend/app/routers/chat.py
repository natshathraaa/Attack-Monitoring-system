from fastapi import APIRouter
from ..schemas.chat import ChatRequest, ChatResponse
from ..services.ai_chat import get_ai_response

router = APIRouter()

# Keyword-based knowledge base — matches current frontend ThreatChat logic
KNOWLEDGE = {
    "critical vulnerabilities": (
        "Currently tracking 2 critical vulnerabilities:\n"
        "1. SQL Injection on api.demo.local (CVSS 9.8)\n"
        "2. Default Credentials on db.demo.local (CVSS 9.1)\n"
        "Immediate remediation recommended for both."
    ),
    "highest risk": (
        "The highest risk asset is db.demo.local with a risk score of 9.3/10, "
        "followed by api.demo.local at 8.7/10. Both require immediate attention."
    ),
    "attack path": (
        "Most critical attack path: Internet -> Firewall -> API Gateway -> Database Server.\n"
        "This path exploits T1190 (Public-Facing App) and T1505 (SQL Injection)."
    ),
    "database": (
        "db.demo.local (10.0.1.50) - Risk: 9.3/10\n"
        "Issues: Default credentials (critical), Outdated TLS 1.1 (medium)\n"
        "Recommendation: Rotate credentials immediately and upgrade to TLS 1.3."
    ),
    "api": (
        "api.demo.local (10.0.1.20) - Risk: 8.7/10\n"
        "Issues: SQL Injection (critical), Broken Access Control (high)\n"
        "Mapped to MITRE T1190, T1059. Patch API input validation urgently."
    ),
    "remediation": (
        "Priority remediation steps:\n"
        "1. Patch SQL Injection on API Gateway (Critical)\n"
        "2. Rotate default credentials on Database (Critical)\n"
        "3. Fix Broken Access Control on Reverse Proxy (High)\n"
        "4. Close Open Port 8080 on CDN Node (High)"
    ),
    "mitre": (
        "MITRE ATT&CK coverage: 22 techniques across 11 tactics.\n"
        "Most affected tactics: Initial Access (4 techniques), "
        "Credential Access (3 techniques), Lateral Movement (2 techniques)."
    ),
    "assets": (
        "Monitoring 8 assets: 2 Critical risk, 3 High risk, 2 Medium risk, 1 Low risk.\n"
        "Asset types: Web Server, API Gateway, Database, CDN, Mail Server, Auth Service, Reverse Proxy, Object Storage."
    ),
    "summary": (
        "Attack Lens Dashboard Summary:\n"
        "- 48 total assets monitored\n"
        "- 12 high-risk assets requiring attention\n"
        "- 8 active vulnerabilities (2 critical)\n"
        "- Most critical path: Internet -> API -> Database"
    ),
}

GREETINGS = {"hello", "hi", "hey", "help", "what can you do"}


def get_response(message: str) -> str:
    lower = message.lower().strip()

    if any(g in lower for g in GREETINGS):
        return (
            "Hello! I'm the Attack Lens Threat Assistant. I can help with:\n"
            "- Critical vulnerabilities and remediation\n"
            "- Asset risk analysis\n"
            "- Attack path information\n"
            "- MITRE ATT&CK mapping\n"
            "Ask me anything about your attack surface!"
        )

    for keyword, response in KNOWLEDGE.items():
        if keyword in lower:
            return response

    return (
        "I can help with: critical vulnerabilities, highest risk assets, "
        "attack paths, database/API security, remediation steps, MITRE mapping, "
        "and asset summaries. Try asking about one of these topics!"
    )


@router.post("/", response_model=ChatResponse)
async def chat(payload: ChatRequest):
    # Try Groq AI first; fall back to keyword matching if no API key configured
    ai_response = await get_ai_response(payload.message)
    if ai_response:
        return ChatResponse(response=ai_response, source="ai")
    response = get_response(payload.message)
    return ChatResponse(response=response, source="keyword")
