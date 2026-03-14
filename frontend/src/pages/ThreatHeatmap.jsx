import { useState, useEffect, useRef } from "react";
import { motion } from "framer-motion";
import { Activity, AlertTriangle, TrendingUp, Zap, Globe } from "lucide-react";
import { threatService } from "../services/threatWebSocketService";

export default function ThreatHeatmap() {
  const [flows, setFlows] = useState([]);
  const [stats, setStats] = useState({
    total_flows: 0,
    high_threats: 0,
    medium_threats: 0,
    low_threats: 0,
  });
  const [connected, setConnected] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => {
    // Connect to threat service
    threatService
      .connect()
      .then(() => {
        setConnected(true);
        setError(null);
        console.log("✅ ThreatHeatmap subscribed to threat stream");
      })
      .catch((e) => {
        console.error("Failed to connect:", e);
        setError("Failed to connect to threat stream");
        setConnected(false);
      });

    // Subscribe to threat updates
    const unsubscribe = threatService.subscribe((event, threat) => {
      if (event === "threat-alert" && threat) {
        // Normalize threat to flow format for display
        const flow = {
          id: threat.correlation_id,
          timestamp: threat.timestamp,
          from: threat.source_ip,
          to: threat.destination_ip,
          severity: threat.severity,
          attack_type: threat.attack_type,
          country: threat.country,
          confidence: threat.confidence,
          reputation_score: threat.reputation_score,
        };
        
        // Keep only last 50 flows for performance
        setFlows((prev) => [flow, ...prev].slice(0, 50));
        
        // Update stats
        setStats((prev) => {
          const newStats = { ...prev, total_flows: prev.total_flows + 1 };
          if (threat.severity === "high") newStats.high_threats++;
          if (threat.severity === "medium") newStats.medium_threats++;
          if (threat.severity === "low") newStats.low_threats++;
          return newStats;
        });
      }
    });

    // Cleanup on unmount
    return () => {
      unsubscribe();
      threatService.disconnect();
    };
  }, []);

  const getThreatColor = (severity) => {
    switch (severity) {
      case "high":
        return "bg-red-600 text-red-100 border-red-500/50";
      case "medium":
        return "bg-orange-600 text-orange-100 border-orange-500/50";
      case "low":
        return "bg-green-600 text-green-100 border-green-500/50";
      default:
        return "bg-gray-600 text-gray-100 border-gray-500/50";
    }
  };

  const getThreatShadow = (severity) => {
    switch (severity) {
      case "high":
        return "shadow-lg shadow-red-500/50";
      case "medium":
        return "shadow-lg shadow-orange-500/50";
      case "low":
        return "shadow-lg shadow-green-500/50";
      default:
        return "shadow-lg shadow-gray-500/50";
    }
  };

  return (
    <div className="space-y-6 pb-8">
      {/* Header */}
      <motion.div
        initial={{ opacity: 0, y: -20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.3 }}
        className="flex items-center justify-between"
      >
        <div>
          <h1 className="text-4xl font-bold text-white mb-2">🔥 Threat Heatmap</h1>
          <p className="text-gray-400">Real-time eBPF kernel monitoring • {flows.length} active threats</p>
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
          <span className="text-sm text-gray-300 font-medium">
            {connected ? "Live" : "Disconnected"}
          </span>
        </motion.div>
      </motion.div>

      {/* Error State */}
      {error && (
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          className="bg-red-900/30 border border-red-500 rounded-lg p-4 text-red-200 flex items-center gap-3"
        >
          <AlertTriangle className="w-5 h-5 flex-shrink-0" />
          <span>{error}</span>
        </motion.div>
      )}

      {/* Stats Cards - Enhanced */}
      <motion.div
        initial={{ opacity: 0 }}
        animate={{ opacity: 1 }}
        transition={{ duration: 0.3, delay: 0.1, staggerChildren: 0.05 }}
        className="grid grid-cols-4 gap-4"
      >
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          className="bg-red-900/30 border border-red-500/50 rounded-lg p-5 relative overflow-hidden group hover:border-red-500 transition"
        >
          <div className="absolute -top-2 -right-2 w-20 h-20 bg-red-500/10 rounded-full group-hover:bg-red-500/20 transition" />
          <div className="flex items-center gap-2 text-red-300 mb-3 relative z-10">
            <motion.div animate={{ rotate: 360 }} transition={{ repeat: Infinity, duration: 3 }}>
              <AlertTriangle className="w-5 h-5" />
            </motion.div>
            <span className="text-sm font-bold uppercase tracking-wide">High Threats</span>
          </div>
          <motion.p
            key={stats.high_threats}
            initial={{ scale: 1.2, opacity: 0 }}
            animate={{ scale: 1, opacity: 1 }}
            className="text-4xl font-black text-red-400 relative z-10"
          >
            {stats.high_threats}
          </motion.p>
        </motion.div>

        <motion.div
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: 0.05 }}
          className="bg-orange-900/30 border border-orange-500/50 rounded-lg p-5 relative overflow-hidden group hover:border-orange-500 transition"
        >
          <div className="absolute -top-2 -right-2 w-20 h-20 bg-orange-500/10 rounded-full group-hover:bg-orange-500/20 transition" />
          <div className="flex items-center gap-2 text-orange-300 mb-3 relative z-10">
            <TrendingUp className="w-5 h-5" />
            <span className="text-sm font-bold uppercase tracking-wide">Medium</span>
          </div>
          <motion.p
            key={stats.medium_threats}
            initial={{ scale: 1.2, opacity: 0 }}
            animate={{ scale: 1, opacity: 1 }}
            className="text-4xl font-black text-orange-400 relative z-10"
          >
            {stats.medium_threats}
          </motion.p>
        </motion.div>

        <motion.div
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: 0.1 }}
          className="bg-green-900/30 border border-green-500/50 rounded-lg p-5 relative overflow-hidden group hover:border-green-500 transition"
        >
          <div className="absolute -top-2 -right-2 w-20 h-20 bg-green-500/10 rounded-full group-hover:bg-green-500/20 transition" />
          <div className="flex items-center gap-2 text-green-300 mb-3 relative z-10">
            <Activity className="w-5 h-5" />
            <span className="text-sm font-bold uppercase tracking-wide">Low</span>
          </div>
          <motion.p
            key={stats.low_threats}
            initial={{ scale: 1.2, opacity: 0 }}
            animate={{ scale: 1, opacity: 1 }}
            className="text-4xl font-black text-green-400 relative z-10"
          >
            {stats.low_threats}
          </motion.p>
        </motion.div>

        <motion.div
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: 0.15 }}
          className="bg-blue-900/30 border border-blue-500/50 rounded-lg p-5 relative overflow-hidden group hover:border-blue-500 transition"
        >
          <div className="absolute -top-2 -right-2 w-20 h-20 bg-blue-500/10 rounded-full group-hover:bg-blue-500/20 transition" />
          <div className="flex items-center gap-2 text-blue-300 mb-3 relative z-10">
            <Zap className="w-5 h-5" />
            <span className="text-sm font-bold uppercase tracking-wide">Total</span>
          </div>
          <motion.p
            key={stats.total_flows}
            initial={{ scale: 1.2, opacity: 0 }}
            animate={{ scale: 1, opacity: 1 }}
            className="text-4xl font-black text-blue-400 relative z-10"
          >
            {stats.total_flows}
          </motion.p>
        </motion.div>
      </motion.div>

      {/* Threat Flows Grid - Enhanced */}
      <motion.div
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.3, delay: 0.2 }}
        className="bg-cyber-darker border border-cyber-border rounded-lg p-6"
      >
        <div className="flex items-center gap-3 mb-4">
          <h2 className="text-xl font-bold text-white">Live Threat Flows</h2>
          <motion.div animate={{ opacity: [0.5, 1] }} transition={{ repeat: Infinity, duration: 1.5 }}>
            <Zap className="w-5 h-5 text-neon-blue" />
          </motion.div>
        </div>

        {flows.length === 0 ? (
          <div className="text-center py-12 text-gray-500">
            <motion.div animate={{ y: [0, -10, 0] }} transition={{ repeat: Infinity, duration: 2 }}>
              <Activity className="w-12 h-12 mx-auto mb-4 opacity-50" />
            </motion.div>
            <p>Waiting for threat events...</p>
          </div>
        ) : (
          <div className="space-y-2 max-h-96 overflow-y-auto pr-2">
            {flows.map((flow, index) => (
              <motion.div
                key={`${flow.id}-${index}`}
                initial={{ opacity: 0, x: -20 }}
                animate={{ opacity: 1, x: 0 }}
                exit={{ opacity: 0 }}
                className={`p-3 rounded-lg border ${getThreatColor(flow.severity)} ${getThreatShadow(
                  flow.severity
                )} text-xs transition-all hover:shadow-xl`}
              >
                <div className="flex items-center justify-between gap-4">
                  <div className="flex-1 min-w-0">
                    <div className="font-mono font-bold truncate">
                      {flow.from} <span className="opacity-60">→</span> {flow.to}
                    </div>
                    <div className="opacity-75 truncate mt-1">{flow.attack_type}</div>
                  </div>

                  <div className="flex-shrink-0 grid grid-cols-4 gap-2 text-center">
                    <div>
                      <div className="opacity-75 text-[10px]">Conf</div>
                      <div className="font-bold">{(flow.confidence * 100).toFixed(0)}%</div>
                    </div>
                    <div>
                      <div className="opacity-75 text-[10px]">Rep</div>
                      <div className="font-bold">{(flow.reputation_score * 100).toFixed(0)}%</div>
                    </div>
                    <div>
                      <div className="opacity-75 text-[10px]">Geo</div>
                      <div className="font-bold">{flow.country}</div>
                    </div>
                    <div>
                      <div className="opacity-75 text-[10px]">Sev</div>
                      <div className="font-bold">{flow.severity[0].toUpperCase()}</div>
                    </div>
                  </div>
                </div>
              </motion.div>
            ))}
          </div>
        )}
      </motion.div>

      {/* Info Box - Enhanced */}
      <motion.div
        initial={{ opacity: 0 }}
        animate={{ opacity: 1 }}
        transition={{ duration: 0.3, delay: 0.3 }}
        className="bg-gradient-to-r from-blue-900/30 to-purple-900/30 border border-blue-500/30 rounded-lg p-5 text-blue-200 text-sm"
      >
        <div className="flex gap-4">
          <Globe className="w-5 h-5 flex-shrink-0 mt-0.5 text-blue-400" />
          <div>
            <p className="font-bold text-blue-300 mb-2">🎯 Real-Time eBPF Threat Detection</p>
            <p className="leading-relaxed">
              This heatmap streams kernel-level security events via eBPF monitoring (Falco engine). Each threat is
              detected with sub-millisecond latency, classified by severity, and correlated with threat intelligence
              (reputation scores, geolocation). Compare to traditional scanners: Nmap/Nessus take 30 minutes per scan.
              Here you see live attacks as they happen.
            </p>
          </div>
        </div>
      </motion.div>
    </div>
  );
}
