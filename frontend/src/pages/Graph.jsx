import { useState, useEffect, useRef } from "react";
import { motion, AnimatePresence } from "framer-motion";
import { Globe, Zap, AlertTriangle, Clock, MapPin, ExternalLink } from "lucide-react";
import { threatService } from "../services/threatWebSocketService";

export default function Graph() {
  const [attackChains, setAttackChains] = useState([]);
  const [selectedChain, setSelectedChain] = useState(null);
  const [connected, setConnected] = useState(false);

  useEffect(() => {
    // Connect to threat service
    threatService
      .connect()
      .then(() => {
        setConnected(true);
        console.log("🔗 Attack Graph subscribed to threat stream");
      })
      .catch((e) => console.error("Failed to connect:", e));

    // Subscribe to updates
    const unsubscribe = threatService.subscribe((event, threat) => {
      if (event === "threat-alert" && threat) {
        // Get current attack chains from threat service
        const chains = threatService.getAttackChains();
        setAttackChains(chains);

        // Auto-select first chain if none selected
        if (!selectedChain && chains.length > 0) {
          setSelectedChain(chains[0]);
        }
      }
    });

    return () => {
      unsubscribe();
      threatService.disconnect();
    };
  }, [selectedChain]);

  const getTacticsDescription = (tactics) => {
    return tactics.join(" ? ");
  };

  const getTacticsColor = (technique) => {
    const lower = technique.toLowerCase();
    if (lower.includes("reconnaissance")) return "bg-blue-500";
    if (lower.includes("credential")) return "bg-red-500";
    if (lower.includes("execution")) return "bg-purple-500";
    if (lower.includes("privilege")) return "bg-red-600";
    if (lower.includes("exfiltration")) return "bg-orange-600";
    return "bg-gray-500";
  };

  const getThreatColor = (level) => {
    const lower = level?.toLowerCase() || "";
    switch (lower) {
      case "high":
        return "text-red-400 bg-red-900/20";
      case "medium":
        return "text-orange-400 bg-orange-900/20";
      case "low":
        return "text-green-400 bg-green-900/20";
      default:
        return "text-gray-400 bg-gray-900/20";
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
          <h1 className="text-4xl font-bold text-white mb-2 flex items-center gap-2">
            <Zap className="w-8 h-8 text-neon-blue" />
            ?? Attack Chain Analysis
          </h1>
          <p className="text-gray-400">Real-time visualization of attack progression from eBPF detections</p>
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

      {/* Active Chains Count */}
      <motion.div
        initial={{ opacity: 0 }}
        animate={{ opacity: 1 }}
        transition={{ delay: 0.1 }}
        className="grid grid-cols-3 gap-4"
      >
        <div className="bg-blue-900/20 border border-blue-500/30 rounded-lg p-4">
          <div className="text-sm text-gray-400">Active Attack Chains</div>
          <div className="text-3xl font-bold text-blue-400">{attackChains.length}</div>
        </div>
        <div className="bg-red-900/20 border border-red-500/30 rounded-lg p-4">
          <div className="text-sm text-gray-400">Critical Chains</div>
          <div className="text-3xl font-bold text-red-400">
            {attackChains.filter((c) => c.severity?.toLowerCase() === "high").length}
          </div>
        </div>
        <div className="bg-orange-900/20 border border-orange-500/30 rounded-lg p-4">
          <div className="text-sm text-gray-400">Unique Attackers</div>
          <div className="text-3xl font-bold text-orange-400">
            {new Set(attackChains.map((c) => c.attacker_ip)).size}
          </div>
        </div>
      </motion.div>

      {/* Main View */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Attack Chains List */}
        <motion.div
          initial={{ opacity: 0, x: -20 }}
          animate={{ opacity: 1, x: 0 }}
          transition={{ delay: 0.2 }}
          className="bg-cyber-darker border border-cyber-border rounded-lg p-6 max-h-96 overflow-y-auto"
        >
          <h2 className="text-lg font-bold text-white mb-4">Attack Chains</h2>

          {attackChains.length === 0 ? (
            <div className="text-center py-12 text-gray-500">
              <AlertTriangle className="w-12 h-12 mx-auto mb-4 opacity-50" />
              <p>Waiting for attack chains...</p>
            </div>
          ) : (
            <div className="space-y-2">
              <AnimatePresence>
                {attackChains.map((chain, idx) => (
                  <motion.button
                    key={chain.correlation_id}
                    initial={{ opacity: 0, x: -10 }}
                    animate={{ opacity: 1, x: 0 }}
                    exit={{ opacity: 0, x: -10 }}
                    onClick={() => setSelectedChain(chain)}
                    className={`w-full text-left p-3 rounded-lg border transition-all ${
                      selectedChain?.correlation_id === chain.correlation_id
                        ? "bg-neon-blue/20 border-neon-blue text-neon-blue"
                        : "bg-white/5 border-gray-600/20 text-gray-300 hover:border-gray-500/50"
                    }`}
                  >
                    <div className="flex items-start justify-between mb-1">
                      <span className="font-mono text-xs">{chain.correlation_id}</span>
                      <span className={`px-2 py-0.5 rounded text-xs font-bold ${getThreatColor(chain.severity)}`}>
                        {chain.severity?.toUpperCase() || "UNKNOWN"}
                      </span>
                    </div>
                    <div className="text-xs opacity-75">
                      <Globe className="inline w-3 h-3 mr-1" />
                      {chain.attacker_ip}
                    </div>
                    <div className="text-xs opacity-60 mt-1">{chain.tactics.join(" ? ")}</div>
                  </motion.button>
                ))}
              </AnimatePresence>
            </div>
          )}
        </motion.div>

        {/* Selected Chain Details */}
        <motion.div
          initial={{ opacity: 0, x: 20 }}
          animate={{ opacity: 1, x: 0 }}
          transition={{ delay: 0.3 }}
          className="lg:col-span-2 bg-cyber-darker border border-cyber-border rounded-lg p-6"
        >
          {selectedChain ? (
            <div className="space-y-6">
              {/* Attack Chain Header */}
              <div>
                <h2 className="text-2xl font-bold text-white mb-2">Attack Chain Details</h2>
                <div className="grid grid-cols-2 gap-4">
                  <div>
                    <div className="text-sm text-gray-400 mb-1">Attacker IP</div>
                    <div className="font-mono text-white bg-black/30 p-2 rounded">{selectedChain.attacker_ip}</div>
                  </div>
                  <div>
                    <div className="text-sm text-gray-400 mb-1">Severity</div>
                    <div className={`font-bold p-2 rounded ${getThreatColor(selectedChain.severity)}`}>
                      {selectedChain.severity?.toUpperCase() || "UNKNOWN"}
                    </div>
                  </div>
                </div>
              </div>

              {/* Attack Timeline */}
              <div>
                <h3 className="text-lg font-bold text-white mb-4 flex items-center gap-2">
                  <Clock className="w-5 h-5" />
                  Attack Timeline
                </h3>

                <div className="relative">
                  {/* Timeline line */}
                  <div className="absolute left-4 top-0 bottom-0 w-0.5 bg-gradient-to-b from-red-500 to-orange-500" />

                  {/* Timeline events */}
                  <div className="space-y-4">
                    {selectedChain.tactics.map((tactic, idx) => (
                      <motion.div
                        key={idx}
                        initial={{ opacity: 0, x: -20 }}
                        animate={{ opacity: 1, x: 0 }}
                        transition={{ delay: idx * 0.1 }}
                        className="relative pl-12"
                      >
                        {/* Timeline dot */}
                        <div className={`absolute left-0 top-1.5 w-9 h-9 rounded-full border-2 border-gray-800 ${getTacticsColor(tactic)} flex items-center justify-center`}>
                          <Zap className="w-4 h-4 text-white" />
                        </div>

                        {/* Event card */}
                        <div className="bg-white/5 border border-gray-600/30 rounded-lg p-4">
                          <div className="font-bold text-white mb-2">{tactic}</div>
                          <div className="text-sm text-gray-400">
                            {idx === 0 && "?? Reconnaissance: Attacker probes network infrastructure"}
                            {idx === 1 && "?? Credential Access: Attempts to gain system access"}
                            {idx === 2 && "?? Exfiltration: Steal data from target"}
                            {idx > 2 && "?? Post-exploitation activities"}
                          </div>
                        </div>
                      </motion.div>
                    ))}
                  </div>
                </div>
              </div>

              {/* Target Information */}
              <div>
                <h3 className="text-lg font-bold text-white mb-3">Targeted Assets</h3>
                <div className="space-y-2">
                  {selectedChain.targets.map((target, idx) => (
                    <motion.div
                      key={idx}
                      initial={{ opacity: 0, y: 10 }}
                      animate={{ opacity: 1, y: 0 }}
                      transition={{ delay: idx * 0.05 }}
                      className="flex items-center justify-between bg-white/5 border border-gray-600/30 rounded-lg p-3"
                    >
                      <div className="font-mono text-sm">
                        <span className="text-neon-blue">{target.ip}</span>
                        <span className="text-gray-500 mx-2">•</span>
                        <span className="text-orange-400">{target.attack_type}</span>
                      </div>
                      <div className="text-xs text-gray-400">
                        {new Date(target.timestamp).toLocaleTimeString()}
                      </div>
                    </motion.div>
                  ))}
                </div>
              </div>

              {/* Response Actions */}
              <div className="border-t border-gray-600/30 pt-4">
                <h3 className="text-lg font-bold text-white mb-3">Response Actions</h3>
                <div className="grid grid-cols-2 gap-3">
                  <button className="flex items-center justify-center gap-2 px-4 py-2 rounded-lg bg-red-600 hover:bg-red-700 transition text-white font-medium">
                    <AlertTriangle className="w-4 h-4" />
                    Isolate Assets
                  </button>
                  <button className="flex items-center justify-center gap-2 px-4 py-2 rounded-lg bg-orange-600 hover:bg-orange-700 transition text-white font-medium">
                    <ExternalLink className="w-4 h-4" />
                    Generate Report
                  </button>
                </div>
              </div>
            </div>
          ) : (
            <div className="text-center py-12 text-gray-500">
              <Globe className="w-12 h-12 mx-auto mb-4 opacity-50" />
              <p>Select an attack chain to view details</p>
            </div>
          )}
        </motion.div>
      </div>
    </div>
  );
}
