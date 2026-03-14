import { useState, useEffect, useRef, useCallback } from "react";
import { motion, AnimatePresence } from "framer-motion";
import {
  AlertTriangle,
  Clock,
  MapPin,
  Zap,
  Shield,
  Copy,
  ExternalLink,
  Trash2,
  Bell,
} from "lucide-react";
import { threatService } from "../services/threatWebSocketService";

export default function Alerts() {
  const [alerts, setAlerts] = useState([]);
  const [dismissedIds, setDismissedIds] = useState(new Set());
  const [stats, setStats] = useState({ high: 0, medium: 0, low: 0 });
  const [connected, setConnected] = useState(false);
  const alertSoundRef = useRef(null);
  const notificationCountRef = useRef(0);

  // Initialize threat service connection
  useEffect(() => {
    threatService
      .connect()
      .then(() => {
        setConnected(true);
        console.log("✅ Alerts subscribed to threat stream");
      })
      .catch((e) => console.error("Failed to connect:", e));

    // Subscribe to threat alerts - consume unified schema events
    const unsubscribe = threatService.subscribe((event, threat) => {
      if (event === "threat-alert" && threat) {
        const threatId = threat.correlation_id;
        // Only show if not dismissed
        if (!dismissedIds.has(threatId)) {
          // Normalize threat object with unified schema fields
          const normalizedThreat = {
            id: threatId,
            timestamp: new Date(threat.timestamp),
            source_ip: threat.source_ip,
            destination_ip: threat.destination_ip,
            severity: threat.severity,
            confidence: threat.confidence,
            reputation_score: threat.reputation_score,
            country: threat.country,
            attack_type: threat.attack_type,
            mitre_tactic: threat.mitre_tactic,
            mitre_technique: threat.mitre_technique,
            rule: threat.rule,
          };
          
          setAlerts((prev) => [normalizedThreat, ...prev].slice(0, 50));
          notificationCountRef.current++;

          // Play sound for high severity threats
          if (threat.severity === "high" && alertSoundRef.current) {
            alertSoundRef.current.play().catch(() => {});
          }

          // Update stats
          setStats((prev) => ({
            high: prev.high + (threat.severity === "high" ? 1 : 0),
            medium: prev.medium + (threat.severity === "medium" ? 1 : 0),
            low: prev.low + (threat.severity === "low" ? 1 : 0),
          }));
        }
      }
    });

    return () => {
      unsubscribe();
      threatService.disconnect();
    };
  }, [dismissedIds]);

  const getThreatColor = (severity) => {
    switch (severity) {
      case "high":
        return "bg-red-900/30 border-red-500/50 text-red-200";
      case "medium":
        return "bg-orange-900/30 border-orange-500/50 text-orange-200";
      case "low":
        return "bg-green-900/30 border-green-500/50 text-green-200";
      default:
        return "bg-gray-900/30 border-gray-500/50 text-gray-200";
    }
  };

  const getThreatBadgeColor = (severity) => {
    switch (severity) {
      case "high":
        return "bg-red-600 text-white";
      case "medium":
        return "bg-orange-600 text-white";
      case "low":
        return "bg-green-600 text-white";
      default:
        return "bg-gray-600 text-white";
    }
  };

  const getSeverityDisplay = (severity) => {
    const mapping = { high: "HIGH", medium: "MEDIUM", low: "LOW" };
    return mapping[severity] || severity.toUpperCase();
  };

  const handleDismiss = (id) => {
    setDismissedIds((prev) => new Set([...prev, id]));
    setAlerts((prev) => prev.filter((a) => a.id !== id));
  };

  const handleCopyIP = (ip) => {
    navigator.clipboard.writeText(ip);
    alert(`Copied: ${ip}`);
  };

  const handleBlockIP = (ip) => {
    console.log(`Block IP action: ${ip}`);
    alert(`Would block IP: ${ip} in production`);
  };

  const handleGenerateReport = (alert) => {
    const report = `
THREAT ALERT REPORT
==================
Time: ${alert.timestamp.toLocaleString()}
Source IP: ${alert.source_ip}
Destination IP: ${alert.destination_ip}
Severity: ${getSeverityDisplay(alert.severity)}
Confidence: ${(alert.confidence * 100).toFixed(0)}%
Reputation: ${(alert.reputation_score * 100).toFixed(0)}%
Attack Type: ${alert.attack_type}
MITRE Tactic: ${alert.mitre_tactic}
MITRE Technique: ${alert.mitre_technique}
Correlation ID: ${alert.id}
Country: ${alert.country}
    `;
    console.log(report);
    alert("Report generated (see console)");
  };

  return (
    <div className="space-y-6">
      {/* Header with live status */}
      <motion.div
        initial={{ opacity: 0, y: -20 }}
        animate={{ opacity: 1, y: 0 }}
        className="flex items-center justify-between"
      >
        <div>
          <h1 className="text-4xl font-bold text-white mb-2 flex items-center gap-2">
            <Bell className="w-8 h-8 text-red-400" />
            🚨 Real-Time Alerts
          </h1>
          <p className="text-gray-400">Live threat notifications from eBPF kernel monitoring</p>
        </div>
        <motion.div
          className="flex items-center gap-3 px-4 py-3 rounded-lg bg-cyber-sidebar border border-cyber-border"
          animate={connected ? { scale: 1 } : { scale: 0.95 }}
        >
          <motion.div
            className={`w-3 h-3 rounded-full ${connected ? "bg-green-500" : "bg-red-500"}`}
            animate={connected ? { scale: [1, 1.2, 1] } : {}}
            transition={{ repeat: connected ? Infinity : 0, duration: 2 }}
          />
          <span className="text-sm text-gray-300 font-medium">{connected ? "Live" : "Offline"}</span>
        </motion.div>
      </motion.div>

      {/* Stats Bar */}
      <motion.div
        initial={{ opacity: 0 }}
        animate={{ opacity: 1 }}
        transition={{ delay: 0.1 }}
        className="grid grid-cols-3 gap-4"
      >
        {[
          { label: "High Threats", count: stats.high, color: "red" },
          { label: "Medium Threats", count: stats.medium, color: "orange" },
          { label: "Low Threats", count: stats.low, color: "green" },
        ].map((stat) => (
          <div
            key={stat.label}
            className={`bg-${stat.color}-900/20 border border-${stat.color}-500/30 rounded-lg p-4`}
          >
            <div className="text-sm text-gray-400 mb-1">{stat.label}</div>
            <div className={`text-3xl font-bold text-${stat.color}-400`}>{stat.count}</div>
          </div>
        ))}
      </motion.div>

      {/* Alerts Stream */}
      <motion.div
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ delay: 0.2 }}
        className="bg-cyber-darker border border-cyber-border rounded-lg p-6"
      >
        <h2 className="text-xl font-bold text-white mb-4 flex items-center gap-2">
          <Zap className="w-5 h-5 text-neon-blue" />
          Incoming Threats (Latest 50)
        </h2>

        {alerts.length === 0 ? (
          <div className="text-center py-12 text-gray-500">
            <AlertTriangle className="w-12 h-12 mx-auto mb-4 opacity-50" />
            <p>Waiting for threat events...</p>
          </div>
        ) : (
          <div className="space-y-2 max-h-96 overflow-y-auto pr-2">
            <AnimatePresence mode="popLayout">
              {alerts.map((alert) => (
                <motion.div
                  key={alert.id}
                  initial={{ opacity: 0, x: -20, scale: 0.9 }}
                  animate={{ opacity: 1, x: 0, scale: 1 }}
                  exit={{ opacity: 0, x: 20 }}
                  className={`p-4 rounded-lg border ${getThreatColor(
                    alert.severity
                  )} transition-all hover:shadow-lg`}
                >
                  {/* Alert Header */}
                  <div className="flex items-start justify-between mb-3">
                    <div className="flex-1">
                      <div className="flex items-center gap-2 mb-1">
                        <span className={`px-2 py-1 rounded text-xs font-bold ${getThreatBadgeColor(alert.severity)}`}>
                          {getSeverityDisplay(alert.severity)}
                        </span>
                        <span className="font-mono text-sm font-bold">{alert.source_ip}</span>
                        <span className="text-gray-400">→</span>
                        <span className="font-mono text-sm font-bold">{alert.destination_ip}</span>
                      </div>
                      <div className="text-xs opacity-75">{alert.attack_type}</div>
                    </div>
                    <button
                      onClick={() => handleDismiss(alert.id)}
                      className="text-gray-400 hover:text-white transition"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </div>

                  {/* Alert Details Grid */}
                  <div className="grid grid-cols-2 gap-2 text-xs mb-3 opacity-80">
                    <div className="flex items-center gap-2">
                      <Clock className="w-3 h-3" />
                      <span>{alert.timestamp.toLocaleTimeString()}</span>
                    </div>
                    <div className="flex items-center gap-2">
                      <MapPin className="w-3 h-3" />
                      <span>🌐 {alert.country}</span>
                    </div>
                    <div>Conf: {(alert.confidence * 100).toFixed(0)}%</div>
                    <div>Rep: {(alert.reputation_score * 100).toFixed(0)}%</div>
                  </div>

                  {/* Action Buttons */}
                  <div className="flex gap-2 text-xs">
                    <button
                      onClick={() => handleCopyIP(alert.source_ip)}
                      className="flex items-center gap-1 px-2 py-1 rounded bg-black/30 hover:bg-black/50 transition"
                    >
                      <Copy className="w-3 h-3" />
                      Copy IP
                    </button>
                    <button
                      onClick={() => handleBlockIP(alert.source_ip)}
                      className="flex items-center gap-1 px-2 py-1 rounded bg-red-600/30 hover:bg-red-600/50 transition"
                    >
                      <Shield className="w-3 h-3" />
                      Block
                    </button>
                    <button
                      onClick={() => handleGenerateReport(alert)}
                      className="flex items-center gap-1 px-2 py-1 rounded bg-blue-600/30 hover:bg-blue-600/50 transition"
                    >
                      <ExternalLink className="w-3 h-3" />
                      Report
                    </button>
                  </div>
                </motion.div>
              ))}
            </AnimatePresence>
          </div>
        )}
      </motion.div>

      {/* Audio element for alerts */}
      <audio
        ref={alertSoundRef}
        src="data:audio/wav;base64,UklGRiYAAABXQVZFZm10IBAAAAABAAEAQB8AAAB9AAACABAAZGF0YQIAAAAAAA=="
      />
    </div>
  );
}
