import { useState, useEffect } from "react";
import { motion, AnimatePresence } from "framer-motion";
import { AlertTriangle, Info, AlertCircle } from "lucide-react";
import { io } from "socket.io-client";
import { fetchApi } from "../api";

const typeConfig = {
  critical: { icon: AlertTriangle, color: "text-neon-red", bg: "bg-neon-red/10", glow: "glow-red" },
  warning: { icon: AlertCircle, color: "text-neon-orange", bg: "bg-neon-orange/10", glow: "glow-orange" },
  info: { icon: Info, color: "text-neon-blue", bg: "bg-neon-blue/10", glow: "glow-blue" },
};

function timeAgo(dateStr) {
  if (!dateStr) return "";
  const seconds = Math.floor((Date.now() - new Date(dateStr).getTime()) / 1000);
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours} hr ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

export default function AlertsPanel() {
  const [alerts, setAlerts] = useState([]);

  useEffect(() => {
    fetchApi("/alerts").then((data) =>
      setAlerts(data.map((a) => ({ ...a, time: timeAgo(a.created_at) })))
    ).catch(console.error);

    // Real-time alert push via Socket.IO
    const socket = io("http://localhost:8000", { transports: ["websocket"] });
    socket.on("new_alert", (alert) => {
      setAlerts((prev) => [{ ...alert, time: "just now" }, ...prev]);
    });
    return () => socket.disconnect();
  }, []);

  return (
    <div className="space-y-3">
      <AnimatePresence>
        {alerts.map((alert, i) => {
          const config = typeConfig[alert.type] || typeConfig.info;
          const Icon = config.icon;

          return (
            <motion.div
              key={alert.id}
              initial={{ opacity: 0, x: -20 }}
              animate={{ opacity: 1, x: 0 }}
              exit={{ opacity: 0, x: 20 }}
              transition={{ delay: i * 0.1, type: "spring", stiffness: 300 }}
              whileHover={{ x: 4 }}
              className={`glass-card ${config.glow} rounded-lg p-4 flex items-start gap-4 cursor-default`}
            >
              <div className={`p-2 rounded-lg ${config.bg} mt-0.5`}>
                <Icon className={`w-4 h-4 ${config.color}`} />
              </div>
              <div className="flex-1 min-w-0">
                <p className="text-sm text-white">{alert.message}</p>
                <p className="text-xs text-gray-500 mt-1">{alert.time}</p>
              </div>
              {alert.type === "critical" && (
                <span className="w-2 h-2 rounded-full bg-neon-red animate-pulse-glow mt-2 shrink-0" />
              )}
            </motion.div>
          );
        })}
      </AnimatePresence>
    </div>
  );
}
