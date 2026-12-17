"""Attack Graph Visualizer v8.2.0
Visualisation des chaînes d'attaque sous forme de graphe.

Fonctionnalités :
- Graphe d'attaque interactif (HTML/SVG)
- Chemins d'attaque colorés par sévérité
- Export JSON/HTML/SVG
- Intégration avec Cross-Domain Correlator
"""
from __future__ import annotations

import json
import html
from typing import Any, Dict, List, Optional, Set, Tuple
from dataclasses import dataclass, field
from enum import Enum


class NodeType(Enum):
    ENTRY_POINT = "entry_point"
    VULNERABILITY = "vulnerability"
    EXPLOIT = "exploit"
    TARGET = "target"
    DATA = "data"
    NETWORK = "network"


class EdgeType(Enum):
    FLOWS_TO = "flows_to"
    EXPLOITS = "exploits"
    LEADS_TO = "leads_to"
    CONTAINS = "contains"


@dataclass
class AttackNode:
    """Nœud du graphe d'attaque."""
    id: str
    label: str
    node_type: NodeType
    severity: str = "info"
    description: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AttackEdge:
    """Arête du graphe d'attaque."""
    source: str
    target: str
    edge_type: EdgeType
    label: str = ""
    weight: float = 1.0


class AttackGraph:
    """Graphe d'attaque."""

    def __init__(self):
        self.nodes: Dict[str, AttackNode] = {}
        self.edges: List[AttackEdge] = []

    def add_node(self, node_id: str, label: str, node_type: NodeType,
                 severity: str = "info", description: str = "", metadata: Dict = None) -> None:
        """Ajoute un nœud au graphe."""
        self.nodes[node_id] = AttackNode(
            id=node_id,
            label=label,
            node_type=node_type,
            severity=severity,
            description=description,
            metadata=metadata or {},
        )

    def add_edge(self, source: str, target: str, edge_type: EdgeType,
                 label: str = "", weight: float = 1.0) -> None:
        """Ajoute une arête au graphe."""
        if source in self.nodes and target in self.nodes:
            self.edges.append(AttackEdge(
                source=source,
                target=target,
                edge_type=edge_type,
                label=label,
                weight=weight,
            ))

    def get_entry_points(self) -> List[AttackNode]:
        """Retourne les points d'entrée."""
        return [n for n in self.nodes.values() if n.node_type == NodeType.ENTRY_POINT]

    def get_critical_path(self) -> List[str]:
        """Retourne le chemin critique (nœuds critiques)."""
        critical_nodes = [n.id for n in self.nodes.values() if n.severity == "critical"]
        return critical_nodes

    def to_dict(self) -> Dict[str, Any]:
        """Exporte le graphe en dictionnaire."""
        return {
            "nodes": [
                {
                    "id": n.id,
                    "label": n.label,
                    "type": n.node_type.value,
                    "severity": n.severity,
                    "description": n.description,
                    "metadata": n.metadata,
                }
                for n in self.nodes.values()
            ],
            "edges": [
                {
                    "source": e.source,
                    "target": e.target,
                    "type": e.edge_type.value,
                    "label": e.label,
                    "weight": e.weight,
                }
                for e in self.edges
            ],
            "stats": {
                "total_nodes": len(self.nodes),
                "total_edges": len(self.edges),
                "critical_nodes": len([n for n in self.nodes.values() if n.severity == "critical"]),
                "high_nodes": len([n for n in self.nodes.values() if n.severity == "high"]),
            },
        }

    def to_html(self, title: str = "Attack Graph") -> str:
        """Exporte le graphe en HTML interactif."""
        graph_data = self.to_dict()

        # Couleurs par sévérité
        severity_colors = {
            "critical": "#ff4757",
            "high": "#ff6348",
            "medium": "#ffa502",
            "low": "#2ed573",
            "info": "#747d8c",
        }

        # Construction du HTML
        html_parts = []
        html_parts.append(f"""<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{html.escape(title)}</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: 'Segoe UI', system-ui, sans-serif; background: #0a0a0f; color: #e0e0e0; min-height: 100vh; }}
        .header {{ background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%); padding: 20px 40px; border-bottom: 2px solid #0f3460; }}
        .header h1 {{ font-size: 1.8em; color: #00d4ff; }}
        .container {{ max-width: 1400px; margin: 0 auto; padding: 30px 20px; }}
        .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; margin-bottom: 30px; }}
        .stat-card {{ background: #1a1a2e; border: 1px solid #0f3460; border-radius: 8px; padding: 15px; text-align: center; }}
        .stat-card .value {{ font-size: 2em; font-weight: bold; }}
        .stat-card .label {{ font-size: 0.85em; color: #888; margin-top: 5px; }}
        .graph-container {{ background: #1a1a2e; border: 1px solid #0f3460; border-radius: 12px; padding: 20px; min-height: 500px; position: relative; }}
        .node {{ position: absolute; padding: 10px 15px; border-radius: 8px; cursor: pointer; transition: all 0.2s; font-size: 0.85em; max-width: 200px; }}
        .node:hover {{ transform: scale(1.05); z-index: 10; }}
        .node-entry {{ background: rgba(0, 212, 255, 0.2); border: 1px solid #00d4ff; }}
        .node-vuln {{ background: rgba(255, 71, 87, 0.2); border: 1px solid #ff4757; }}
        .node-exploit {{ background: rgba(255, 165, 2, 0.2); border: 1px solid #ffa502; }}
        .node-target {{ background: rgba(46, 213, 115, 0.2); border: 1px solid #2ed573; }}
        .legend {{ display: flex; gap: 20px; margin-top: 20px; flex-wrap: wrap; }}
        .legend-item {{ display: flex; align-items: center; gap: 8px; font-size: 0.85em; }}
        .legend-color {{ width: 16px; height: 16px; border-radius: 4px; }}
        .edge {{ stroke: #0f3460; stroke-width: 2; fill: none; }}
        .edge-critical {{ stroke: #ff4757; stroke-width: 3; }}
        .edge-high {{ stroke: #ff6348; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>{html.escape(title)}</h1>
    </div>
    <div class="container">
        <div class="stats">
            <div class="stat-card">
                <div class="value">{graph_data['stats']['total_nodes']}</div>
                <div class="label">Nodes</div>
            </div>
            <div class="stat-card">
                <div class="value">{graph_data['stats']['total_edges']}</div>
                <div class="label">Edges</div>
            </div>
            <div class="stat-card">
                <div class="value" style="color: #ff4757">{graph_data['stats']['critical_nodes']}</div>
                <div class="label">Critical</div>
            </div>
            <div class="stat-card">
                <div class="value" style="color: #ff6348">{graph_data['stats']['high_nodes']}</div>
                <div class="label">High</div>
            </div>
        </div>
        <div class="graph-container">
            <svg width="100%" height="500" viewBox="0 0 1200 500">
""")

        # Positionnement simple des nœuds
        node_positions = {}
        x, y = 100, 100
        for i, node in enumerate(graph_data["nodes"]):
            col = i % 4
            row = i // 4
            nx = 100 + col * 250
            ny = 80 + row * 120
            node_positions[node["id"]] = (nx, ny)

            color = severity_colors.get(node["severity"], "#747d8c")
            html_parts.append(f"""
                <g class="node-group" transform="translate({nx}, {ny})">
                    <rect width="180" height="60" rx="8" fill="{color}20" stroke="{color}" stroke-width="2"/>
                    <text x="90" y="25" text-anchor="middle" fill="{color}" font-size="12" font-weight="bold">{html.escape(node['label'][:20])}</text>
                    <text x="90" y="45" text-anchor="middle" fill="#888" font-size="10">{html.escape(node['type'])}</text>
                </g>
""")

        # Arêtes
        for edge in graph_data["edges"]:
            if edge["source"] in node_positions and edge["target"] in node_positions:
                x1, y1 = node_positions[edge["source"]]
                x2, y2 = node_positions[edge["target"]]
                edge_class = "edge-critical" if edge.get("weight", 1.0) > 0.8 else "edge"
                html_parts.append(f"""
                <line x1="{x1 + 90}" y1="{y1 + 30}" x2="{x2 + 90}" y2="{y2 + 30}" class="{edge_class}"/>
""")

        html_parts.append("""
            </svg>
        </div>
        <div class="legend">
            <div class="legend-item"><div class="legend-color" style="background: #00d4ff"></div> Entry Point</div>
            <div class="legend-item"><div class="legend-color" style="background: #ff4757"></div> Vulnerability</div>
            <div class="legend-item"><div class="legend-color" style="background: #ffa502"></div> Exploit</div>
            <div class="legend-item"><div class="legend-color" style="background: #2ed573"></div> Target</div>
        </div>
    </div>
</body>
</html>
""")

        return "\n".join(html_parts)


class AttackGraphBuilder:
    """Builder pour le graphe d'attaque."""

    def __init__(self):
        self.graph = AttackGraph()

    def build_from_correlations(self, correlations: List[Dict]) -> AttackGraph:
        """Construit le graphe depuis les corrélations cross-domain."""
        for corr in correlations:
            source_id = f"source_{corr['source_finding']}"
            target_id = f"target_{corr['target_finding']}"

            # Ajoute les nœuds
            self.graph.add_node(
                node_id=source_id,
                label=corr["source_domain"],
                node_type=NodeType.VULNERABILITY,
                severity="high" if corr["confidence"] > 0.7 else "medium",
                description=corr["description"],
            )
            self.graph.add_node(
                node_id=target_id,
                label=corr["target_domain"],
                node_type=NodeType.TARGET,
                severity="critical" if corr["confidence"] > 0.8 else "high",
                description=corr["description"],
            )

            # Ajoute l'arête
            self.graph.add_edge(
                source=source_id,
                target=target_id,
                edge_type=EdgeType.LEADS_TO,
                label=corr["type"],
                weight=corr["confidence"],
            )

        return self.graph

    def build_from_findings(self, findings: List[Dict]) -> AttackGraph:
        """Construit le graphe depuis les findings."""
        for finding in findings:
            node_id = finding.get("id", "")
            severity = finding.get("severity", "info").lower()

            self.graph.add_node(
                node_id=node_id,
                label=finding.get("type", "unknown"),
                node_type=NodeType.VULNERABILITY,
                severity=severity,
                description=finding.get("description", ""),
            )

        return self.graph
