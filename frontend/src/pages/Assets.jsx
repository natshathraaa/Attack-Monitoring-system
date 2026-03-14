import { useState, useEffect } from "react";
import { motion } from "framer-motion";
import { Scan, Loader2 } from "lucide-react";
import { fetchApi } from "../api";

function riskBadge(risk) {
  if (risk >= 8) return { label: "Critical", classes: "bg-neon-red/10 text-neon-red" };
  if (risk >= 6) return { label: "High", classes: "bg-neon-orange/10 text-neon-orange" };
  if (risk >= 4) return { label: "Medium", classes: "bg-neon-yellow/10 text-neon-yellow" };
  return { label: "Low", classes: "bg-neon-green/10 text-neon-green" };
}

function statusBadge(status) {
  return status === "Active"
    ? "bg-neon-green/10 text-neon-green"
    : "bg-gray-500/10 text-gray-500";
}

export default function Assets() {
  const [assets, setAssets] = useState([]);
  const [scanTarget, setScanTarget] = useState("");
  const [scanType, setScanType] = useState("nmap");
  const [scanning, setScanning] = useState(false);
  const [scanMsg, setScanMsg] = useState("");
  const [scanSessionId, setScanSessionId] = useState(null);

  const loadAssets = () => fetchApi("/assets?source=real").then(setAssets).catch(console.error);

  useEffect(() => { loadAssets(); }, []);

  async function handleScan(e) {
    e.preventDefault();
    if (!scanTarget.trim()) return;
    setScanning(true);
    setScanMsg("");
    try {
      const res = await fetchApi("/assets/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: scanTarget.trim(), scan_type: scanType }),
      });
      setScanSessionId(res.scan_session_id || null);
      setScanMsg(`${scanType.toUpperCase()} scan started for ${res.target}. Results will appear shortly.`);

      // Poll scan status endpoint if session id is available; fallback to timed refresh.
      if (res.scan_session_id) {
        const poll = setInterval(async () => {
          try {
            const status = await fetchApi(`/assets/scan/sessions/${res.scan_session_id}`);
            if (status.status === "completed" || status.status === "failed") {
              clearInterval(poll);
              loadAssets();
              setScanMsg(`Scan ${status.status}. Hosts: ${status.hosts_scanned}, New assets: ${status.new_assets}, New vulnerabilities: ${status.new_vulnerabilities}`);
              setScanSessionId(null);
            }
          } catch {
            clearInterval(poll);
            setScanSessionId(null);
          }
        }, 3000);
      } else {
        setTimeout(loadAssets, 10000);
      }
    } catch {
      setScanMsg("Scan failed. Check that nmap is installed on the server.");
    } finally {
      setScanning(false);
    }
  }

  return (
    <motion.div
      initial={{ opacity: 0 }}
      animate={{ opacity: 1 }}
      className="space-y-6"
    >
      <div>
        <h1 className="text-2xl font-bold text-white mb-1">Asset Inventory</h1>
        <p className="text-sm text-gray-500">Discovered assets across your attack surface</p>
      </div>

      {/* Network Scanner */}
      <div className="glass-card glow-green rounded-xl p-5">
        <h2 className="text-sm font-semibold text-neon-green mb-3 uppercase tracking-wider">Network Scanner</h2>
        <form onSubmit={handleScan} className="flex gap-3 items-center">
          <input
            type="text"
            value={scanTarget}
            onChange={(e) => setScanTarget(e.target.value)}
            placeholder="Target IP or range (e.g. 192.168.1.0/24)"
            className="flex-1 bg-cyber-bg border border-cyber-border rounded-lg px-4 py-2 text-sm text-white placeholder-gray-500 focus:outline-none focus:border-neon-green"
          />
          <select
            value={scanType}
            onChange={(e) => setScanType(e.target.value)}
            className="bg-cyber-bg border border-cyber-border rounded-lg px-3 py-2 text-sm text-white"
          >
            <option value="nmap">Nmap</option>
            <option value="zap">OWASP ZAP</option>
            <option value="both">Both</option>
          </select>
          <button
            type="submit"
            disabled={scanning}
            className="flex items-center gap-2 px-5 py-2 rounded-lg bg-neon-green/10 text-neon-green border border-neon-green/30 text-sm font-semibold hover:bg-neon-green/20 transition-colors disabled:opacity-50"
          >
            {scanning ? <Loader2 className="w-4 h-4 animate-spin" /> : <Scan className="w-4 h-4" />}
            {scanning ? "Scanning…" : "Scan"}
          </button>
        </form>
        {scanMsg && <p className="mt-2 text-xs text-neon-green/70">{scanMsg}</p>}
        {scanSessionId && <p className="mt-1 text-xs text-neon-blue/70">Tracking scan session #{scanSessionId}</p>}
      </div>

      <div className="glass-card glow-blue rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-cyber-border">
                <th className="text-left px-6 py-4 text-gray-400 font-medium">Asset Name</th>
                <th className="text-left px-6 py-4 text-gray-400 font-medium">Type</th>
                <th className="text-left px-6 py-4 text-gray-400 font-medium">IP Address</th>
                <th className="text-left px-6 py-4 text-gray-400 font-medium">Risk Score</th>
                <th className="text-left px-6 py-4 text-gray-400 font-medium">Status</th>
              </tr>
            </thead>
            <tbody>
              {assets.map((asset, i) => {
                const badge = riskBadge(asset.risk);
                return (
                  <motion.tr
                    key={asset.id}
                    initial={{ opacity: 0, x: -10 }}
                    animate={{ opacity: 1, x: 0 }}
                    transition={{ delay: i * 0.06 }}
                    className="border-b border-cyber-border/50 hover:bg-white/[0.02] transition-colors"
                  >
                    <td className="px-6 py-4 text-white font-mono">{asset.name}</td>
                    <td className="px-6 py-4 text-gray-400">{asset.type}</td>
                    <td className="px-6 py-4 text-gray-400 font-mono">{asset.ip}</td>
                    <td className="px-6 py-4">
                      <span className={`px-3 py-1 rounded-full text-xs font-bold ${badge.classes}`}>
                        {asset.risk.toFixed(1)} — {badge.label}
                      </span>
                    </td>
                    <td className="px-6 py-4">
                      <span className={`px-3 py-1 rounded-full text-xs font-bold ${statusBadge(asset.status)}`}>
                        {asset.status}
                      </span>
                    </td>
                  </motion.tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </motion.div>
  );
}
