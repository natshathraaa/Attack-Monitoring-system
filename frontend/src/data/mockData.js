export const assets = [
  { id: 1, name: "web.demo.local", type: "Web Server", ip: "192.168.1.10", risk: 4.2, status: "Active" },
  { id: 2, name: "api.demo.local", type: "API Gateway", ip: "192.168.1.20", risk: 7.1, status: "Active" },
  { id: 3, name: "db.demo.local", type: "Database", ip: "192.168.1.30", risk: 9.3, status: "Active" },
  { id: 4, name: "cdn.demo.local", type: "CDN Node", ip: "192.168.1.40", risk: 2.1, status: "Active" },
  { id: 5, name: "mail.demo.local", type: "Mail Server", ip: "192.168.1.50", risk: 6.8, status: "Inactive" },
  { id: 6, name: "auth.demo.local", type: "Auth Service", ip: "192.168.1.60", risk: 8.5, status: "Active" },
  { id: 7, name: "proxy.demo.local", type: "Reverse Proxy", ip: "192.168.1.70", risk: 3.4, status: "Active" },
  { id: 8, name: "storage.demo.local", type: "Object Storage", ip: "192.168.1.80", risk: 5.6, status: "Active" },
];

export const vulnerabilities = [
  { id: 1, asset: "api.demo.local", severity: "high", issue: "Open Port 8080", description: "Publicly exposed API port without rate limiting or authentication middleware.", remediation: "Close port 8080 or restrict access via firewall rules. Implement API gateway with rate limiting and require authentication tokens for all endpoints." },
  { id: 2, asset: "db.demo.local", severity: "critical", issue: "SQL Injection Vector", description: "Unparameterized query endpoint allowing potential SQL injection attacks.", remediation: "Use parameterized queries or prepared statements for all database operations. Deploy a Web Application Firewall (WAF) and conduct input validation on all user-supplied data." },
  { id: 3, asset: "web.demo.local", severity: "medium", issue: "Outdated TLS 1.1", description: "Server still supports deprecated TLS 1.1 protocol, vulnerable to downgrade attacks.", remediation: "Disable TLS 1.0 and 1.1 in web server configuration. Enforce TLS 1.2+ with strong cipher suites and enable HSTS headers." },
  { id: 4, asset: "auth.demo.local", severity: "high", issue: "Weak Password Policy", description: "No minimum password complexity enforced on the authentication service.", remediation: "Enforce minimum 12-character passwords with complexity requirements. Implement MFA, account lockout after failed attempts, and integrate with a breached-password database check." },
  { id: 5, asset: "mail.demo.local", severity: "medium", issue: "Missing SPF Record", description: "Email server lacks SPF DNS record, enabling spoofing attacks.", remediation: "Add SPF, DKIM, and DMARC DNS records to prevent email spoofing. Configure DMARC policy to reject unauthorized senders." },
  { id: 6, asset: "storage.demo.local", severity: "low", issue: "Verbose Error Messages", description: "Storage API returns stack traces in error responses.", remediation: "Configure production error handling to return generic error messages. Log detailed stack traces server-side only and never expose internal paths or framework versions." },
  { id: 7, asset: "api.demo.local", severity: "high", issue: "Broken Access Control", description: "IDOR vulnerability allows horizontal privilege escalation on user endpoints.", remediation: "Implement server-side authorization checks on every request. Use indirect object references, validate resource ownership, and apply the principle of least privilege." },
  { id: 8, asset: "db.demo.local", severity: "critical", issue: "Default Credentials", description: "Database instance running with factory-default admin credentials.", remediation: "Immediately rotate all default credentials. Use strong, unique passwords managed via a secrets vault. Disable default admin accounts and enforce role-based access control." },
];

export const alerts = [
  { id: 1, message: "Critical vulnerability detected on db.demo.local", type: "critical", time: "2 min ago" },
  { id: 2, message: "New asset discovered: proxy.demo.local", type: "info", time: "5 min ago" },
  { id: 3, message: "Port scan detected from 203.0.113.42", type: "warning", time: "12 min ago" },
  { id: 4, message: "SSL certificate expiring on web.demo.local", type: "warning", time: "18 min ago" },
  { id: 5, message: "Brute force attempt on auth.demo.local", type: "critical", time: "25 min ago" },
  { id: 6, message: "New vulnerability found: Open Port 8080", type: "critical", time: "32 min ago" },
  { id: 7, message: "Asset mail.demo.local went offline", type: "info", time: "1 hr ago" },
  { id: 8, message: "Patch available for api.demo.local", type: "info", time: "2 hr ago" },
];

export const attackGraphData = {
  nodes: [
    { data: { id: "internet", label: "Internet", risk: "entry" } },
    { data: { id: "firewall", label: "Firewall", risk: "low" } },
    { data: { id: "web", label: "Web Server", risk: "medium" } },
    { data: { id: "api", label: "API Gateway", risk: "high" } },
    { data: { id: "auth", label: "Auth Service", risk: "high" } },
    { data: { id: "db", label: "Database", risk: "critical" } },
    { data: { id: "storage", label: "Storage", risk: "medium" } },
  ],
  edges: [
    { data: { source: "internet", target: "firewall" } },
    { data: { source: "firewall", target: "web" } },
    { data: { source: "firewall", target: "api" } },
    { data: { source: "web", target: "api" } },
    { data: { source: "api", target: "auth" } },
    { data: { source: "api", target: "db" } },
    { data: { source: "auth", target: "db" } },
    { data: { source: "db", target: "storage" } },
  ],
};

export const riskDistribution = {
  labels: ["Critical", "High", "Medium", "Low"],
  data: [2, 3, 2, 1],
  colors: ["#ff3366", "#ff8c00", "#ffd600", "#00ff88"],
};

export const vulnerabilityTrends = {
  labels: ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"],
  critical: [1, 2, 1, 3, 2, 4, 3, 2, 3, 2, 1, 2],
  high: [3, 4, 2, 5, 3, 6, 4, 3, 5, 3, 2, 3],
  medium: [5, 3, 6, 4, 5, 3, 7, 5, 4, 6, 4, 2],
  low: [2, 1, 3, 2, 1, 2, 3, 2, 1, 2, 3, 1],
};

export const stats = {
  totalAssets: 48,
  highRisk: 12,
  mediumRisk: 18,
  lowRisk: 18,
};

// --- MITRE ATT&CK Mapping Data ---
export const mitreTactics = [
  "Initial Access",
  "Execution",
  "Persistence",
  "Privilege Escalation",
  "Defense Evasion",
  "Credential Access",
  "Discovery",
  "Lateral Movement",
  "Collection",
  "Exfiltration",
  "Impact",
];

export const mitreTechniques = [
  { id: "T1190", name: "Exploit Public-Facing App", tactic: "Initial Access", assets: ["api.demo.local", "web.demo.local"], severity: "high" },
  { id: "T1133", name: "External Remote Services", tactic: "Initial Access", assets: ["api.demo.local"], severity: "medium" },
  { id: "T1059", name: "Command & Scripting Interpreter", tactic: "Execution", assets: ["web.demo.local", "db.demo.local"], severity: "high" },
  { id: "T1053", name: "Scheduled Task/Job", tactic: "Execution", assets: ["db.demo.local"], severity: "medium" },
  { id: "T1098", name: "Account Manipulation", tactic: "Persistence", assets: ["auth.demo.local"], severity: "high" },
  { id: "T1136", name: "Create Account", tactic: "Persistence", assets: ["auth.demo.local", "db.demo.local"], severity: "critical" },
  { id: "T1068", name: "Exploitation for Privilege Escalation", tactic: "Privilege Escalation", assets: ["api.demo.local", "db.demo.local"], severity: "critical" },
  { id: "T1078", name: "Valid Accounts", tactic: "Privilege Escalation", assets: ["auth.demo.local", "db.demo.local"], severity: "critical" },
  { id: "T1562", name: "Impair Defenses", tactic: "Defense Evasion", assets: ["web.demo.local"], severity: "medium" },
  { id: "T1070", name: "Indicator Removal", tactic: "Defense Evasion", assets: ["db.demo.local", "storage.demo.local"], severity: "high" },
  { id: "T1110", name: "Brute Force", tactic: "Credential Access", assets: ["auth.demo.local"], severity: "high" },
  { id: "T1555", name: "Credentials from Password Stores", tactic: "Credential Access", assets: ["auth.demo.local", "db.demo.local"], severity: "critical" },
  { id: "T1046", name: "Network Service Discovery", tactic: "Discovery", assets: ["api.demo.local", "web.demo.local", "db.demo.local"], severity: "medium" },
  { id: "T1082", name: "System Information Discovery", tactic: "Discovery", assets: ["storage.demo.local", "web.demo.local"], severity: "low" },
  { id: "T1021", name: "Remote Services", tactic: "Lateral Movement", assets: ["api.demo.local", "db.demo.local"], severity: "high" },
  { id: "T1210", name: "Exploitation of Remote Services", tactic: "Lateral Movement", assets: ["api.demo.local"], severity: "critical" },
  { id: "T1005", name: "Data from Local System", tactic: "Collection", assets: ["db.demo.local", "storage.demo.local"], severity: "high" },
  { id: "T1114", name: "Email Collection", tactic: "Collection", assets: ["mail.demo.local"], severity: "medium" },
  { id: "T1041", name: "Exfiltration Over C2 Channel", tactic: "Exfiltration", assets: ["db.demo.local"], severity: "critical" },
  { id: "T1567", name: "Exfiltration Over Web Service", tactic: "Exfiltration", assets: ["api.demo.local", "storage.demo.local"], severity: "high" },
  { id: "T1485", name: "Data Destruction", tactic: "Impact", assets: ["db.demo.local", "storage.demo.local"], severity: "critical" },
  { id: "T1489", name: "Service Stop", tactic: "Impact", assets: ["web.demo.local", "api.demo.local"], severity: "high" },
];

// --- Attack Simulation Paths ---
export const attackSimulations = [
  {
    id: "sim1",
    name: "Database Breach via API",
    description: "Attacker exploits public-facing API to reach the database",
    path: [
      { node: "internet", label: "Attacker enters from the internet", technique: "Reconnaissance" },
      { node: "firewall", label: "Passes through misconfigured firewall rule", technique: "T1190 - Exploit Public-Facing App" },
      { node: "api", label: "Exploits Open Port 8080 on API Gateway", technique: "T1190 - Open Port Exploitation" },
      { node: "db", label: "SQL Injection to access Database", technique: "T1059 - Command Injection" },
      { node: "storage", label: "Exfiltrates data from Object Storage", technique: "T1041 - Exfiltration Over C2" },
    ],
  },
  {
    id: "sim2",
    name: "Credential Theft via Web Server",
    description: "Attacker compromises web server to steal auth credentials",
    path: [
      { node: "internet", label: "Attacker initiates from the internet", technique: "Reconnaissance" },
      { node: "firewall", label: "Bypasses firewall via allowed HTTP traffic", technique: "T1133 - External Remote Services" },
      { node: "web", label: "Exploits outdated TLS on Web Server", technique: "T1562 - Impair Defenses" },
      { node: "api", label: "Lateral movement to API Gateway", technique: "T1210 - Exploit Remote Services" },
      { node: "auth", label: "Brute forces Auth Service credentials", technique: "T1110 - Brute Force" },
      { node: "db", label: "Uses stolen creds to access Database", technique: "T1078 - Valid Accounts" },
    ],
  },
];

// --- AI Threat Chat Knowledge Base ---
export const chatKnowledge = {
  greetings: ["hello", "hi", "hey", "help"],
  responses: {
    greetings: "Hello, Analyst! I'm your AI Threat Intelligence assistant. Ask me about:\n\u2022 Attack paths and risks\n\u2022 Asset vulnerabilities\n\u2022 MITRE ATT&CK mappings\n\u2022 Remediation priorities\n\u2022 Risk scores and trends",

    "critical vulnerabilities": "There are 2 critical vulnerabilities detected:\n\n1. SQL Injection Vector on db.demo.local \u2014 Unparameterized queries allow SQL injection.\n   \u2192 Remediation: Use parameterized queries + deploy WAF.\n\n2. Default Credentials on db.demo.local \u2014 Factory-default admin credentials active.\n   \u2192 Remediation: Immediately rotate credentials, use a secrets vault.",

    "highest risk": "The highest risk asset is db.demo.local with a risk score of 9.3/10.\n\nIt has 2 critical vulnerabilities:\n\u2022 SQL Injection Vector\n\u2022 Default Credentials\n\nThis asset is reachable via multiple attack paths through the API Gateway.",

    "attack path": "The most dangerous attack path is:\n\nInternet \u2192 Firewall \u2192 API Gateway \u2192 Database \u2192 Storage\n\nThis path exploits:\n1. Open Port 8080 on the API\n2. SQL Injection on the Database\n3. Data exfiltration from Storage\n\nRecommendation: Close port 8080 and implement parameterized queries immediately.",

    "database": "db.demo.local (192.168.1.30) \u2014 Risk Score: 9.3 (Critical)\n\nVulnerabilities:\n\u2022 SQL Injection Vector (Critical)\n\u2022 Default Credentials (Critical)\n\nMITRE Techniques: T1059, T1068, T1078, T1555, T1005, T1041, T1485\n\nThis is your #1 priority for remediation.",

    "api": "api.demo.local (192.168.1.20) \u2014 Risk Score: 7.1 (High)\n\nVulnerabilities:\n\u2022 Open Port 8080 (High)\n\u2022 Broken Access Control (High)\n\nThis asset is a critical gateway \u2014 attackers use it to pivot to the database and auth service.",

    "remediation": "Priority Remediation Order:\n\n1. db.demo.local \u2014 Rotate default credentials NOW, fix SQL injection\n2. auth.demo.local \u2014 Enforce strong password policy + MFA\n3. api.demo.local \u2014 Close port 8080, fix IDOR vulnerability\n4. web.demo.local \u2014 Upgrade to TLS 1.2+\n5. mail.demo.local \u2014 Add SPF/DKIM/DMARC records\n6. storage.demo.local \u2014 Suppress verbose error messages",

    "mitre": "Your assets are mapped to 22 MITRE ATT&CK techniques across all 11 tactics.\n\nMost targeted tactics:\n\u2022 Privilege Escalation \u2014 2 critical techniques\n\u2022 Credential Access \u2014 2 techniques including brute force\n\u2022 Impact \u2014 Data destruction risk on db + storage\n\nMost targeted asset: db.demo.local appears in 12 technique mappings.",

    "assets": "You have 8 monitored assets:\n\n\u2022 db.demo.local (9.3) \u2014 Critical\n\u2022 auth.demo.local (8.5) \u2014 High\n\u2022 api.demo.local (7.1) \u2014 High\n\u2022 mail.demo.local (6.8) \u2014 High\n\u2022 storage.demo.local (5.6) \u2014 Medium\n\u2022 web.demo.local (4.2) \u2014 Medium\n\u2022 proxy.demo.local (3.4) \u2014 Low\n\u2022 cdn.demo.local (2.1) \u2014 Low",

    "summary": "Attack Surface Summary:\n\n\u2022 48 total assets monitored\n\u2022 8 vulnerabilities detected (2 critical, 3 high, 2 medium, 1 low)\n\u2022 12 high-risk assets requiring immediate attention\n\u2022 Top threat: SQL Injection + Default Credentials on database\n\u2022 Most dangerous path: Internet \u2192 API \u2192 Database\n\u2022 22 MITRE ATT&CK techniques mapped",

    "default": "I can help with:\n\u2022 \"critical vulnerabilities\" \u2014 View critical issues\n\u2022 \"highest risk\" \u2014 Find the riskiest asset\n\u2022 \"attack path\" \u2014 See dangerous attack routes\n\u2022 \"database\" or \"api\" \u2014 Asset details\n\u2022 \"remediation\" \u2014 Priority fix order\n\u2022 \"mitre\" \u2014 ATT&CK mapping summary\n\u2022 \"assets\" \u2014 Full asset overview\n\u2022 \"summary\" \u2014 Overall security posture",
  },
};
