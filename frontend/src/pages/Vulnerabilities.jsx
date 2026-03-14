import { useState, useEffect } from "react";
import { motion } from "framer-motion";
import VulnerabilityCard from "../components/VulnerabilityCard";
import { fetchApi } from "../api";

export default function Vulnerabilities() {
  const [vulnerabilities, setVulnerabilities] = useState([]);

  useEffect(() => {
    fetchApi("/vulnerabilities?source=real").then((data) =>
      setVulnerabilities(data.map((v) => ({ ...v, asset: v.asset_name })))
    ).catch(console.error);
  }, []);

  return (
    <motion.div
      initial={{ opacity: 0 }}
      animate={{ opacity: 1 }}
      className="space-y-6"
    >
      <div>
        <h1 className="text-2xl font-bold text-white mb-1">Vulnerabilities</h1>
        <p className="text-sm text-gray-500">Detected security issues across monitored assets</p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
        {vulnerabilities.map((vuln, i) => (
          <VulnerabilityCard key={vuln.id} vuln={vuln} index={i} />
        ))}
      </div>
    </motion.div>
  );
}
