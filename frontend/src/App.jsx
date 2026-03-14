import { Routes, Route, useLocation } from "react-router-dom";
import { AnimatePresence } from "framer-motion";
import Sidebar from "./components/Sidebar";
import Navbar from "./components/Navbar";
import ThreatChat from "./components/ThreatChat";
import Graph from "./pages/Graph";
import MitreAttack from "./pages/MitreAttack";
import Alerts from "./pages/Alerts";
import ThreatHeatmap from "./pages/ThreatHeatmap";
import "./App.css";

function App() {
  const location = useLocation();

  return (
    <div className="flex min-h-screen bg-cyber-bg text-white">
      <Sidebar />
      <div className="flex-1 ml-64 flex flex-col">
        <Navbar />
        <main className="flex-1 p-8 overflow-y-auto">
          <AnimatePresence mode="wait">
            <Routes location={location} key={location.pathname}>
              <Route path="/" element={<ThreatHeatmap />} />
              <Route path="/graph" element={<Graph />} />
              <Route path="/mitre" element={<MitreAttack />} />
              <Route path="/alerts" element={<Alerts />} />
            </Routes>
          </AnimatePresence>
        </main>
      </div>
      <ThreatChat />
    </div>
  );
}

export default App;
