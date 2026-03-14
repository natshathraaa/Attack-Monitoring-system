import { NavLink } from "react-router-dom";
import { motion } from "framer-motion";
import {
  LayoutDashboard,
  Server,
  ShieldAlert,
  GitBranch,
  Bell,
  Crosshair,
  Grid3x3,
  Activity,
} from "lucide-react";

const links = [
  { to: "/", icon: Activity, label: "Threat Heatmap" },
  { to: "/graph", icon: GitBranch, label: "Attack Graph" },
  { to: "/mitre", icon: Grid3x3, label: "MITRE ATT&CK" },
  { to: "/alerts", icon: Bell, label: "Alerts" },
];

export default function Sidebar() {
  return (
    <aside className="fixed left-0 top-0 h-screen w-64 bg-cyber-sidebar border-r border-cyber-border flex flex-col z-50">
      <div className="flex items-center gap-3 px-6 py-6 border-b border-cyber-border">
        <Crosshair className="w-8 h-8 text-neon-blue" />
        <div>
          <h1 className="text-lg font-bold text-white tracking-wide">Attack Lens</h1>
          <p className="text-[11px] text-gray-500 tracking-widest uppercase">Surface Monitor</p>
        </div>
      </div>

      <nav className="flex-1 px-3 py-4 space-y-1">
        {links.map(({ to, icon: Icon, label }) => (
          <NavLink
            key={to}
            to={to}
            className={({ isActive }) =>
              `group flex items-center gap-3 px-4 py-3 rounded-lg transition-all duration-200 ${
                isActive
                  ? "bg-neon-blue/10 text-neon-blue"
                  : "text-gray-400 hover:bg-white/5 hover:text-white"
              }`
            }
          >
            {({ isActive }) => (
              <motion.div
                className="flex items-center gap-3 w-full"
                whileHover={{ x: 4 }}
                transition={{ type: "spring", stiffness: 300 }}
              >
                <Icon className={`w-5 h-5 ${isActive ? "text-neon-blue" : ""}`} />
                <span className="text-sm font-medium">{label}</span>
                {isActive && (
                  <motion.div
                    layoutId="activeIndicator"
                    className="ml-auto w-1.5 h-1.5 rounded-full bg-neon-blue"
                    initial={{ scale: 0 }}
                    animate={{ scale: 1 }}
                  />
                )}
              </motion.div>
            )}
          </NavLink>
        ))}
      </nav>

      <div className="px-6 py-4 border-t border-cyber-border">
        <p className="text-[10px] text-gray-600 uppercase tracking-widest">v1.0.0 — Attack Lens</p>
      </div>
    </aside>
  );
}
