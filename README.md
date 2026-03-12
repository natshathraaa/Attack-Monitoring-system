# Attack Monitoring System 🛡️

A **kernel-level threat detection and correlation system** that captures network attacks, correlates them with MITRE ATT&CK tactics, and streams live insights via WebSocket.

---

## 🏗️ System Architecture

```
┌──────────────────────────────────────┐
│      Kernel (eBPF Collector)        │
│  Captures: Port scans, data exfil,  │
│  brute force, malware, escalation   │
└──────────────┬──────────────────────┘
               │
               ▼
┌──────────────────────────────────────┐
│   Backend (FastAPI + Asyncio)       │
│  • Threat Classification (MITRE)    │
│  • Event Correlation (by source IP) │
│  • Shared Event Stream (broadcast)  │
│  • WebSocket Endpoint (stable TTL)  │
└──────────────┬──────────────────────┘
               │ WebSocket
               ▼
┌──────────────────────────────────────┐
│    Frontend (React + Vite)          │
│  ✓ Threat Heatmap (live stats)      │
│  ✓ Attack Graph (correlated chains) │
│  ✓ MITRE ATT&CK (tactic coverage)   │
│  ✓ Alerts (high-severity stream)    │
└──────────────────────────────────────┘

---


