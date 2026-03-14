import { Search, Bell, User } from "lucide-react";
import { motion } from "framer-motion";

export default function Navbar() {
  return (
    <header className="sticky top-0 z-40 h-16 bg-cyber-sidebar/80 backdrop-blur-xl border-b border-cyber-border flex items-center justify-between px-8">
      <div className="flex items-center gap-4">
        <h2 className="text-base font-semibold text-white hidden md:block">
          Attack Surface Monitoring Platform
        </h2>
      </div>

      <div className="flex items-center gap-3 flex-1 max-w-md mx-8">
        <div className="relative w-full">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-gray-500" />
          <input
            type="text"
            placeholder="Search assets, vulnerabilities..."
            className="w-full bg-white/5 border border-cyber-border rounded-lg pl-10 pr-4 py-2 text-sm text-gray-300 placeholder-gray-600 focus:outline-none focus:border-neon-blue/50 focus:ring-1 focus:ring-neon-blue/20 transition-all"
          />
        </div>
      </div>

      <div className="flex items-center gap-4">
        <motion.button
          whileHover={{ scale: 1.1 }}
          whileTap={{ scale: 0.95 }}
          className="relative p-2 rounded-lg bg-white/5 hover:bg-white/10 transition-colors"
        >
          <Bell className="w-5 h-5 text-gray-400" />
          <span className="absolute top-1 right-1 w-2 h-2 bg-neon-red rounded-full animate-pulse-glow" />
        </motion.button>

        <div className="flex items-center gap-3 pl-4 border-l border-cyber-border">
          <div className="w-8 h-8 rounded-full bg-gradient-to-br from-neon-blue to-neon-purple flex items-center justify-center">
            <User className="w-4 h-4 text-white" />
          </div>
          <div className="hidden md:block">
            <p className="text-sm font-medium text-white leading-none">Security Analyst</p>
            <p className="text-[11px] text-gray-500">SOC Team</p>
          </div>
        </div>
      </div>
    </header>
  );
}
