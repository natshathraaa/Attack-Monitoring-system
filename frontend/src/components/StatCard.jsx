import { motion, useMotionValue, useTransform, animate } from "framer-motion";
import { useEffect } from "react";

function Counter({ target }) {
  const count = useMotionValue(0);
  const rounded = useTransform(count, (v) => Math.round(v));

  useEffect(() => {
    const controls = animate(count, target, { duration: 2, ease: "easeOut" });
    return controls.stop;
  }, [count, target]);

  return <motion.span>{rounded}</motion.span>;
}

const glowMap = {
  red: "glow-red",
  orange: "glow-orange",
  green: "glow-green",
  blue: "glow-blue",
};

const colorMap = {
  red: "text-neon-red",
  orange: "text-neon-orange",
  green: "text-neon-green",
  blue: "text-neon-blue",
};

const bgMap = {
  red: "bg-neon-red/10",
  orange: "bg-neon-orange/10",
  green: "bg-neon-green/10",
  blue: "bg-neon-blue/10",
};

export default function StatCard({ title, value, icon: Icon, color = "blue" }) {
  return (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      whileHover={{ y: -4, scale: 1.02 }}
      transition={{ type: "spring", stiffness: 300, damping: 20 }}
      className={`glass-card ${glowMap[color]} rounded-xl p-6 cursor-default`}
    >
      <div className="flex items-center justify-between mb-4">
        <div className={`p-3 rounded-lg ${bgMap[color]}`}>
          <Icon className={`w-6 h-6 ${colorMap[color]}`} />
        </div>
      </div>
      <p className="text-3xl font-bold text-white mb-1">
        <Counter target={value} />
      </p>
      <p className="text-sm text-gray-400">{title}</p>
    </motion.div>
  );
}
