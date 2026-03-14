import { useState, useEffect } from "react";
import { motion } from "framer-motion";
import { Server, ShieldAlert, ShieldCheck, ShieldX } from "lucide-react";
import {
  Chart as ChartJS,
  ArcElement,
  Tooltip,
  Legend,
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  Filler,
} from "chart.js";
import { Pie, Line } from "react-chartjs-2";
import StatCard from "../components/StatCard";
import { fetchApi } from "../api";

ChartJS.register(ArcElement, Tooltip, Legend, CategoryScale, LinearScale, PointElement, LineElement, Filler);

const pieOptions = {
  responsive: true,
  maintainAspectRatio: false,
  plugins: {
    legend: {
      position: "bottom",
      labels: { color: "#94a3b8", padding: 16, usePointStyle: true, pointStyleWidth: 10 },
    },
  },
};

const lineOptions = {
  responsive: true,
  maintainAspectRatio: false,
  scales: {
    x: { ticks: { color: "#64748b" }, grid: { color: "#1a234020" } },
    y: { ticks: { color: "#64748b" }, grid: { color: "#1a234040" } },
  },
  plugins: {
    legend: {
      position: "top",
      labels: { color: "#94a3b8", usePointStyle: true, pointStyleWidth: 10, padding: 16 },
    },
  },
};

const containerVariants = {
  hidden: { opacity: 0 },
  visible: { opacity: 1, transition: { staggerChildren: 0.1 } },
};

export default function Dashboard() {
  const [stats, setStats] = useState({ totalAssets: 0, highRisk: 0, mediumRisk: 0, lowRisk: 0 });
  const [riskDist, setRiskDist] = useState(null);
  const [trends, setTrends] = useState(null);

  useEffect(() => {
    fetchApi("/stats?source=real").then(setStats).catch(console.error);
    fetchApi("/risk-distribution?source=real").then(setRiskDist).catch(console.error);
    fetchApi("/vulnerability-trends?source=real").then(setTrends).catch(console.error);
  }, []);

  const pieData = riskDist
    ? {
        labels: riskDist.labels,
        datasets: [
          {
            data: riskDist.data,
            backgroundColor: riskDist.colors.map((c) => c + "cc"),
            borderColor: riskDist.colors,
            borderWidth: 2,
          },
        ],
      }
    : null;

  const lineData = trends
    ? {
        labels: trends.labels,
        datasets: [
          { label: "Critical", data: trends.critical, borderColor: "#ff3366", backgroundColor: "rgba(255,51,102,0.1)", fill: true, tension: 0.4 },
          { label: "High", data: trends.high, borderColor: "#ff8c00", backgroundColor: "rgba(255,140,0,0.1)", fill: true, tension: 0.4 },
          { label: "Medium", data: trends.medium, borderColor: "#ffd600", backgroundColor: "rgba(255,214,0,0.05)", fill: true, tension: 0.4 },
          { label: "Low", data: trends.low, borderColor: "#00ff88", backgroundColor: "rgba(0,255,136,0.05)", fill: true, tension: 0.4 },
        ],
      }
    : null;

  return (
    <motion.div variants={containerVariants} initial="hidden" animate="visible" className="space-y-8">
      <div>
        <h1 className="text-2xl font-bold text-white mb-1">Dashboard</h1>
        <p className="text-sm text-gray-500">Real-time attack surface overview</p>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-6">
        <StatCard title="Total Assets" value={stats.totalAssets} icon={Server} color="blue" />
        <StatCard title="High Risk" value={stats.highRisk} icon={ShieldX} color="red" />
        <StatCard title="Medium Risk" value={stats.mediumRisk} icon={ShieldAlert} color="orange" />
        <StatCard title="Low Risk" value={stats.lowRisk} icon={ShieldCheck} color="green" />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: 0.3 }}
          className="glass-card glow-blue rounded-xl p-6"
        >
          <h3 className="text-white font-semibold mb-4">Risk Distribution</h3>
          <div style={{ height: 280 }}>
            {pieData ? <Pie data={pieData} options={pieOptions} /> : <p className="text-gray-500 text-center pt-20">Loading...</p>}
          </div>
        </motion.div>

        <motion.div
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: 0.4 }}
          className="glass-card glow-blue rounded-xl p-6 lg:col-span-2"
        >
          <h3 className="text-white font-semibold mb-4">Vulnerability Trends</h3>
          <div style={{ height: 280 }}>
            {lineData ? <Line data={lineData} options={lineOptions} /> : <p className="text-gray-500 text-center pt-20">Loading...</p>}
          </div>
        </motion.div>
      </div>
    </motion.div>
  );
}
