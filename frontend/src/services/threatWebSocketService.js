/**
 * ThreatWebSocketService
 * Subscribes to real-time eBPF threat stream and manages threat data
 */

class ThreatWebSocketService {
  constructor() {
    this.ws = null;
    this.listeners = new Set();
    this.threats = [];
    this.attackChains = new Map(); // correlation_id -> attack chain
    this.reconnectAttempts = 0;
    this.maxReconnectAttempts = 5;
  }

  connect() {
    const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    const wsUrl = `${protocol}//localhost:8000/api/threat-heatmap/ws/heatmap`;

    return new Promise((resolve, reject) => {
      try {
        this.ws = new WebSocket(wsUrl);

        this.ws.onopen = () => {
          console.log("✅ ThreatWebSocketService connected");
          this.reconnectAttempts = 0;
          resolve();
        };

        this.ws.onmessage = (event) => {
          try {
            const threatEvent = JSON.parse(event.data);
            this.processThreat(threatEvent);
            this.notifyListeners("threat-update", { threats: this.threats });
          } catch (e) {
            console.error("Failed to parse threat message:", e);
          }
        };

        this.ws.onerror = (error) => {
          console.error("WebSocket error:", error);
          reject(error);
        };

        this.ws.onclose = () => {
          console.log("❌ WebSocket disconnected");
          if (this.reconnectAttempts < this.maxReconnectAttempts) {
            this.reconnectAttempts++;
            setTimeout(() => this.connect(), 3000);
          }
        };
      } catch (e) {
        reject(e);
      }
    });
  }

  processThreat(event) {
    // Unified schema object used across all pages.
    const threat = {
      id: `${event.correlation_id}-${event.source_ip}-${Date.now()}`,
      timestamp: Number(event.timestamp),
      source_ip: event.source_ip,
      destination_ip: event.destination_ip,
      country: event.country || "Unknown",
      severity: event.severity,
      confidence: event.confidence,
      reputation_score: event.reputation_score,
      attack_type: event.attack_type,
      mitre_tactic: event.mitre_tactic,
      mitre_technique: event.mitre_technique,
      correlation_id: event.correlation_id || "unknown",
    };

    // Add to threats list (keep last 100)
    this.threats.unshift(threat);
    this.threats = this.threats.slice(0, 100);

    // Build attack chains by correlation_id
    this.updateAttackChain(threat);

    // Notify listeners about new threat
    this.notifyListeners("threat-alert", threat);
  }

  updateAttackChain(threat) {
    const corrId = threat.correlation_id;
    if (!this.attackChains.has(corrId)) {
      this.attackChains.set(corrId, {
        correlation_id: corrId,
        attacker_ip: threat.source_ip,
        targets: [],
        tactics: [],
        start_time: threat.timestamp,
        end_time: threat.timestamp,
        severity: threat.severity,
      });
    }

    const chain = this.attackChains.get(corrId);
    chain.targets.push({
      ip: threat.destination_ip,
      timestamp: threat.timestamp,
      attack_type: threat.attack_type,
    });
    chain.end_time = threat.timestamp;

    // Use schema tactic directly; infer as fallback.
    const tactic = threat.mitre_tactic || this.inferTactic(corrId, threat.attack_type || "");
    if (tactic && !chain.tactics.includes(tactic)) {
      chain.tactics.push(tactic);
    }
  }

  inferTactic(correlationId, ruleName) {
    // Map rules and correlation IDs to MITRE tactics
    const lower = (correlationId + ruleName).toLowerCase();
    
    if (lower.includes("port_scan")) return "Reconnaissance";
    if (lower.includes("brute_force")) return "Credential Access";
    if (lower.includes("privilege_escalation")) return "Privilege Escalation";
    if (lower.includes("data_exfil")) return "Exfiltration";
    if (lower.includes("malware")) return "Execution";
    if (lower.includes("lateral")) return "Lateral Movement";
    
    return "Defense Evasion";
  }

  getAttackChains() {
    return Array.from(this.attackChains.values());
  }

  getThreatsByLevel(level) {
    return this.threats.filter((t) => t.severity === level);
  }

  getThreatsByAttacker(ip) {
    return this.threats.filter((t) => t.source_ip === ip);
  }

  subscribe(listener) {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  notifyListeners(event, data) {
    this.listeners.forEach((listener) => {
      if (typeof listener === "function") {
        listener(event, data);
      }
    });
  }

  disconnect() {
    if (this.ws) {
      this.ws.close();
    }
  }
}

export const threatService = new ThreatWebSocketService();
