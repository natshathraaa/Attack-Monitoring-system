import { useState, useEffect } from "react";
import { motion, AnimatePresence } from "framer-motion";
import { Zap, TrendingUp, AlertTriangle, Shield } from "lucide-react";
import { threatService } from "../services/threatWebSocketService";

// MITRE ATT&CK tactics and their descriptions
const MITRE_TACTICS = [
  { id: "reconnaissance", name: "Reconnaissance", color: "from-blue-500 to-blue-600", icon: "🔍" },
  { id: "resource_development", name: "Resource Development", color: "from-indigo-500 to-indigo-600", icon: "🛠️" },
  { id: "initial_access", name: "Initial Access", color: "from-purple-500 to-purple-600", icon: "🚪" },
  { id: "execution", name: "Execution", color: "from-pink-500 to-pink-600", icon: "⚡" },
  { id: "persistence", name: "Persistence", color: "from-red-500 to-red-600", icon: "📌" },
  { id: "privilege_escalation", name: "Privilege Escalation", color: "from-orange-500 to-orange-600", icon: "📈" },
  { id: "defense_evasion", name: "Defense Evasion", color: "from-yellow-500 to-yellow-600", icon: "🎭" },
  { id: "credential_access", name: "Credential Access", color: "from-green-500 to-green-600", icon: "🔐" },
  { id: "discovery", name: "Discovery", color: "from-emerald-500 to-emerald-600", icon: "🔎" },
  { id: "lateral_movement", name: "Lateral Movement", color: "from-teal-500 to-teal-600", icon: "🔗" },
  { id: "collection", name: "Collection", color: "from-cyan-500 to-cyan-600", icon: "📊" },
  { id: "command_control", name: "Command & Control", color: "from-blue-400 to-blue-500", icon: "📡" },
  { id: "exfiltration", name: "Exfiltration", color: "from-rose-500 to-rose-600", icon: "📤" },
  { id: "impact", name: "Impact", color: "from-fuchsia-500 to-fuchsia-600", icon: "💥" },
];

export default function MitreAttack() {
  const [tacticCounts, setTacticCounts] = useState({});
  const [connected, setConnected] = useState(false);
  const [selectedTactic, setSelectedTactic] = useState(null);
  const [detectionCoverage, setDetectionCoverage] = useState(87);

  useEffect(() => {
    // Connect to threat service
    threatService
      .connect()
      .then(() => {
        setConnected(true);
        console.log("✅ MITRE page subscribed to threat stream");
      })
      .catch((e) => console.error("Failed to connect:", e));

    // Subscribe to updates - consume unified schema with direct mitre_tactic
    const unsubscribe = threatService.subscribe((event, threat) => {
      if (event === "threat-alert" && threat) {
        // Use mitre_tactic directly from unified schema
        const tactic = threat.mitre_tactic ? threat.mitre_tactic.toLowerCase().replace(/ /g, "_") : "defense_evasion";
        setTacticCounts((prev) => ({
          ...prev,
          [tactic]: (prev[tactic] || 0) + 1,
        }));

        // Update detection coverage (simulated)
        setDetectionCoverage((prev) => Math.min(prev + 0.1, 98));
      }
    });

    return () => {
      unsubscribe();
      threatService.disconnect();
    };
  }, []);

  const getTacticData = (tacticId) => {
    return MITRE_TACTICS.find((t) => t.id === tacticId);
  };

  const getTacticCount = (tacticId) => {
    return tacticCounts[tacticId] || 0;
  };

  const getTacticIntensity = (count) => {
    if (count === 0) return "opacity-30";
    if (count < 5) return "opacity-50";
    if (count < 10) return "opacity-70";
    return "opacity-100";
  };

  const topTactics = MITRE_TACTICS.sort((a, b) => getTacticCount(b.id) - getTacticCount(a.id)).slice(0, 5);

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
          <h1 className="text-4xl font-bold text-white mb-2">🛡️ MITRE ATT&CK Framework</h1>
          <p className="text-gray-400">Real-time threat classification and detection coverage</p>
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

      {/* Coverage Stats */}
      <motion.div
        initial={{ opacity: 0 }}
        animate={{ opacity: 1 }}
        transition={{ delay: 0.1 }}
        className="grid grid-cols-3 gap-4"
      >
        <div className="bg-green-900/20 border border-green-500/30 rounded-lg p-4">
          <div className="text-sm text-gray-400">Detection Coverage</div>
          <div className="text-3xl font-bold text-green-400">{detectionCoverage.toFixed(1)}%</div>
          <div className="text-xs text-gray-500 mt-1">Tactics detected</div>
        </div>
        <div className="bg-red-900/20 border border-red-500/30 rounded-lg p-4">
          <div className="text-sm text-gray-400">Total Tactics</div>
          <div className="text-3xl font-bold text-red-400">{MITRE_TACTICS.length}</div>
          <div className="text-xs text-gray-500 mt-1">In framework</div>
        </div>
        <div className="bg-orange-900/20 border border-orange-500/30 rounded-lg p-4">
          <div className="text-sm text-gray-400">Threats Classified</div>
          <div className="text-3xl font-bold text-orange-400">
            {Object.values(tacticCounts).reduce((a, b) => a + b, 0)}
          </div>
          <div className="text-xs text-gray-500 mt-1">Today</div>
        </div>
      </motion.div>

      {/* Main Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Tactics Grid */}
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: 0.2 }}
          className="lg:col-span-2"
        >
          <h2 className="text-xl font-bold text-white mb-4">MITRE Tactics Heatmap</h2>
          <div className="grid grid-cols-2 gap-3">
            <AnimatePresence>
              {MITRE_TACTICS.map((tactic, idx) => (
                <motion.button
                  key={tactic.id}
                  initial={{ opacity: 0, scale: 0.9 }}
                  animate={{ opacity: 1, scale: 1 }}
                  exit={{ opacity: 0, scale: 0.9 }}
                  onClick={() => setSelectedTactic(tactic)}
                  className={`relative p-4 rounded-lg border transition-all ${getTacticIntensity(getTacticCount(tactic.id))} hover:scale-105 ${
                    selectedTactic?.id === tactic.id
                      ? "border-neon-blue bg-white/10"
                      : "border-gray-600/20 bg-white/5 hover:border-gray-500/50"
                  }`}
                >
                  {/* Gradient background based on intensity */}
                  <div
                    className={`absolute inset-0 rounded-lg opacity-20 bg-gradient-to-br ${tactic.color}`}
                    style={{ opacity: (getTacticCount(tactic.id) / 20) * 0.3 }}
                  />

                  <div className="relative z-10">
                    <div className="text-2xl mb-2">{tactic.icon}</div>
                    <div className="font-bold text-sm text-white mb-1">{tactic.name}</div>
                    <div className="text-lg font-black text-gray-300">{getTacticCount(tactic.id)}</div>
                  </div>
                </motion.button>
              ))}
            </AnimatePresence>
          </div>
        </motion.div>

        {/* Top Tactics Sidebar */}
        <motion.div
          initial={{ opacity: 0, x: 20 }}
          animate={{ opacity: 1, x: 0 }}
          transition={{ delay: 0.3 }}
          className="bg-cyber-darker border border-cyber-border rounded-lg p-6"
        >
          <h2 className="text-lg font-bold text-white mb-4 flex items-center gap-2">
            <TrendingUp className="w-5 h-5" />
            Most Active
          </h2>
          <div className="space-y-3">
            {topTactics.map((tactic, idx) => (
              <motion.div
                key={tactic.id}
                initial={{ opacity: 0, x: 20 }}
                animate={{ opacity: 1, x: 0 }}
                transition={{ delay: idx * 0.1 }}
                className="bg-white/5 border border-gray-600/20 rounded-lg p-3"
              >
                <div className="flex items-center justify-between mb-2">
                  <span className="text-sm font-bold text-white">{tactic.icon} {tactic.name}</span>
                  <span className="px-2 py-1 rounded bg-red-500/30 text-red-300 text-xs font-bold">
                    {getTacticCount(tactic.id)}
                  </span>
                </div>
                <div className="w-full bg-gray-700/30 rounded-full h-2">
                  <motion.div
                    className={`h-full rounded-full bg-gradient-to-r ${tactic.color}`}
                    initial={{ width: 0 }}
                    animate={{ width: `${Math.min((getTacticCount(tactic.id) / 10) * 100, 100)}%` }}
                    transition={{ duration: 0.5 }}
                  />
                </div>
              </motion.div>
            ))}
          </div>
        </motion.div>
      </div>

      {/* Detailed View */}
      {selectedTactic && (
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          className="bg-cyber-darker border border-cyber-border rounded-lg p-6"
        >
          <h2 className="text-2xl font-bold text-white mb-4">
            {selectedTactic.icon} {selectedTactic.name} Details
          </h2>

          <div className="grid grid-cols-3 gap-4 mb-6">
            <div>
              <div className="text-sm text-gray-400 mb-1">Total Detections</div>
              <div className="text-3xl font-bold text-white">{getTacticCount(selectedTactic.id)}</div>
            </div>
            <div>
              <div className="text-sm text-gray-400 mb-1">Examples</div>
              <div className="text-sm text-gray-300">
                {selectedTactic.id === "reconnaissance" && "Port scanning, network mapping"}
                {selectedTactic.id === "credential_access" && "Brute force, phishing"}
                {selectedTactic.id === "privilege_escalation" && "Kernel exploits, UAC bypass"}
                {selectedTactic.id === "exfiltration" && "Data transfer, compression"}
                {selectedTactic.id === "execution" && "Command execution, scripts"}
                {selectedTactic.id === "lateral_movement" && "Pass-the-hash, RDP abuse"}
                {selectedTactic.id !== "reconnaissance" &&
                  selectedTactic.id !== "credential_access" &&
                  selectedTactic.id !== "privilege_escalation" &&
                  selectedTactic.id !== "exfiltration" &&
                  selectedTactic.id !== "execution" &&
                  selectedTactic.id !== "lateral_movement" &&
                  "See MITRE documentation"}
              </div>
            </div>
            <div>
              <div className="text-sm text-gray-400 mb-1">Risk Level</div>
              <div className="flex items-center gap-2">
                <AlertTriangle className="w-5 h-5 text-red-400" />
                <span className="font-bold text-red-400">High</span>
              </div>
            </div>
          </div>

          <div className="bg-white/5 border border-gray-600/20 rounded-lg p-4">
            <p className="text-sm text-gray-300">
              {selectedTactic.name} techniques are being detected by our kernel-level eBPF monitoring. Real-time threat
              feed updates provide the latest threat intelligence to classify and respond to attacks using the MITRE
              ATT&CK framework.
            </p>
          </div>
        </motion.div>
      )}
    </div>
  );
}
