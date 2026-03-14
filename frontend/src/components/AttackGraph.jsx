import { useRef, useEffect, useCallback, useMemo } from "react";
import CytoscapeComponent from "react-cytoscapejs";

const riskColors = {
  entry: "#00d4ff",
  low: "#00ff88",
  medium: "#ffd600",
  high: "#ff8c00",
  critical: "#ff3366",
};

const stylesheet = [
  {
    selector: "node",
    style: {
      label: "data(label)",
      "text-valign": "bottom",
      "text-margin-y": 8,
      color: "#94a3b8",
      "font-size": 12,
      "background-color": (ele) => riskColors[ele.data("risk")] || "#00d4ff",
      width: 40,
      height: 40,
      "border-width": 2,
      "border-color": (ele) => riskColors[ele.data("risk")] || "#00d4ff",
      "border-opacity": 0.5,
      "background-opacity": 0.8,
      "overlay-opacity": 0,
    },
  },
  {
    selector: "edge",
    style: {
      width: 2,
      "line-color": "#1a2340",
      "target-arrow-color": "#00d4ff",
      "target-arrow-shape": "triangle",
      "curve-style": "bezier",
      "arrow-scale": 0.8,
    },
  },
  {
    selector: ".sim-active-node",
    style: {
      "border-width": 4,
      "border-color": "#ff3366",
      "background-color": "#ff3366",
      "background-opacity": 1,
      width: 50,
      height: 50,
    },
  },
  {
    selector: ".sim-visited-node",
    style: {
      "border-width": 3,
      "border-color": "#ff3366",
      "border-opacity": 0.6,
      "background-opacity": 0.9,
    },
  },
  {
    selector: ".sim-active-edge",
    style: {
      "line-color": "#ff3366",
      "target-arrow-color": "#ff3366",
      width: 3,
      "line-style": "solid",
    },
  },
  {
    selector: ".sim-visited-edge",
    style: {
      "line-color": "#ff3366",
      "target-arrow-color": "#ff3366",
      width: 2,
      "line-style": "dashed",
      "line-opacity": 0.5,
    },
  },
];

const layout = {
  name: "breadthfirst",
  directed: true,
  padding: 50,
  spacingFactor: 1.5,
  animate: true,
  animationDuration: 800,
};

export default function AttackGraph({ graphData, simulationPath, simulationStep, onCyReady }) {
  const cyRef = useRef(null);

  const elements = useMemo(() => {
    if (!graphData) return [];
    return [
      ...graphData.nodes.map((n) => ({ data: { ...n.data } })),
      ...graphData.edges.map((e) => ({ data: { ...e.data } })),
    ];
  }, [graphData]);

  const handleCy = useCallback(
    (cy) => {
      cyRef.current = cy;
      if (onCyReady) onCyReady(cy);
      cy.on("tap", "node", (evt) => {
        const node = evt.target;
        cy.animate({ center: { eles: node }, zoom: 1.5 }, { duration: 400 });
      });
    },
    [onCyReady]
  );

  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;

    cy.elements().removeClass("sim-active-node sim-visited-node sim-active-edge sim-visited-edge");

    if (!simulationPath || simulationStep < 0) return;

    for (let i = 0; i <= simulationStep && i < simulationPath.length; i++) {
      const nodeId = simulationPath[i].node;
      const node = cy.getElementById(nodeId);

      if (i === simulationStep) {
        node.addClass("sim-active-node");
      } else {
        node.addClass("sim-visited-node");
      }

      if (i > 0) {
        const prevId = simulationPath[i - 1].node;
        const edge = cy.edges(`[source="${prevId}"][target="${nodeId}"]`);
        if (edge.length > 0) {
          if (i === simulationStep) {
            edge.addClass("sim-active-edge");
          } else {
            edge.addClass("sim-visited-edge");
          }
        }
      }
    }

    const activeNode = cy.getElementById(simulationPath[simulationStep].node);
    if (activeNode.length > 0) {
      cy.animate({ center: { eles: activeNode }, zoom: 1.3 }, { duration: 500 });
    }
  }, [simulationPath, simulationStep]);

  return (
    <div className="glass-card glow-blue rounded-xl overflow-hidden" style={{ height: 500 }}>
      {elements.length > 0 ? (
        <CytoscapeComponent
          elements={elements}
          stylesheet={stylesheet}
          layout={layout}
          style={{ width: "100%", height: "100%" }}
          cy={handleCy}
          userZoomingEnabled
          userPanningEnabled
          boxSelectionEnabled={false}
        />
      ) : (
        <div className="flex items-center justify-center h-full text-gray-500">Loading graph...</div>
      )}
    </div>
  );
}
