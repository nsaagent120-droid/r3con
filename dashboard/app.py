"""Web Dashboard v8.0.0
Interface web temps réel pour r3con.

Fonctionnalités :
- Vue d'ensemble des analyses en cours
- Visualisation des findings
- Corrélations cross-domain
- Scores de risque
- Historique des scans
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

# Ajoute le parent au path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

DASHBOARD_DIR = Path(__file__).resolve().parent


class DashboardHandler(BaseHTTPRequestHandler):
    """Handler HTTP pour le dashboard web."""

    def log_message(self, format, *args):
        pass

    def _send_html(self, html: str, status: int = 200) -> None:
        body = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, data: dict, status: int = 200) -> None:
        body = json.dumps(data, ensure_ascii=False, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/" or path == "/index.html":
            self._send_html(self._get_index_html())
        elif path == "/api/stats":
            self._send_json(self._get_stats())
        elif path == "/api/findings":
            self._send_json(self._get_findings())
        elif path.startswith("/api/scan"):
            self._handle_scan(parse_qs(parsed.query))
        else:
            self._send_html("<h1>404 Not Found</h1>", 404)

    def _get_index_html(self) -> str:
        """Retourne la page HTML principale."""
        return """<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>r3con Dashboard v8.0.0</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: 'Segoe UI', system-ui, sans-serif; background: #0a0a0f; color: #e0e0e0; min-height: 100vh; }
        .header { background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%); padding: 20px 40px; border-bottom: 2px solid #0f3460; display: flex; align-items: center; justify-content: space-between; }
        .header h1 { font-size: 1.8em; color: #00d4ff; }
        .header .version { background: #0f3460; padding: 5px 15px; border-radius: 20px; font-size: 0.9em; color: #00d4ff; }
        .container { max-width: 1400px; margin: 0 auto; padding: 30px 20px; }
        .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 20px; margin-bottom: 30px; }
        .card { background: #1a1a2e; border: 1px solid #0f3460; border-radius: 12px; padding: 25px; transition: transform 0.2s, box-shadow 0.2s; }
        .card:hover { transform: translateY(-3px); box-shadow: 0 8px 25px rgba(0, 212, 255, 0.15); }
        .card h3 { color: #00d4ff; margin-bottom: 15px; font-size: 1.1em; }
        .card .value { font-size: 2.5em; font-weight: bold; color: #fff; }
        .card .label { font-size: 0.85em; color: #888; margin-top: 5px; }
        .severity-critical { color: #ff4757; }
        .severity-high { color: #ff6348; }
        .severity-medium { color: #ffa502; }
        .severity-low { color: #2ed573; }
        .findings-table { width: 100%; border-collapse: collapse; margin-top: 20px; }
        .findings-table th, .findings-table td { padding: 12px 15px; text-align: left; border-bottom: 1px solid #0f3460; }
        .findings-table th { background: #16213e; color: #00d4ff; font-weight: 600; }
        .findings-table tr:hover { background: #16213e; }
        .badge { padding: 4px 12px; border-radius: 12px; font-size: 0.8em; font-weight: 600; }
        .badge-critical { background: rgba(255, 71, 87, 0.2); color: #ff4757; }
        .badge-high { background: rgba(255, 99, 72, 0.2); color: #ff6348; }
        .badge-medium { background: rgba(255, 165, 2, 0.2); color: #ffa502; }
        .badge-low { background: rgba(46, 213, 115, 0.2); color: #2ed573; }
        .btn { background: #0f3460; color: #00d4ff; border: 1px solid #00d4ff; padding: 10px 20px; border-radius: 8px; cursor: pointer; font-size: 0.9em; transition: all 0.2s; }
        .btn:hover { background: #00d4ff; color: #0a0a0f; }
        .input { background: #0a0a0f; border: 1px solid #0f3460; color: #e0e0e0; padding: 10px 15px; border-radius: 8px; width: 100%; font-size: 0.9em; }
        .input:focus { outline: none; border-color: #00d4ff; }
        .form-group { margin-bottom: 15px; }
        .form-group label { display: block; margin-bottom: 5px; color: #888; font-size: 0.85em; }
        .progress-bar { height: 6px; background: #0f3460; border-radius: 3px; overflow: hidden; margin-top: 10px; }
        .progress-fill { height: 100%; background: linear-gradient(90deg, #00d4ff, #0f3460); transition: width 0.5s; }
        .tabs { display: flex; gap: 10px; margin-bottom: 20px; border-bottom: 2px solid #0f3460; padding-bottom: 10px; }
        .tab { padding: 10px 20px; cursor: pointer; color: #888; border-bottom: 2px solid transparent; transition: all 0.2s; }
        .tab.active { color: #00d4ff; border-bottom-color: #00d4ff; }
        .tab-content { display: none; }
        .tab-content.active { display: block; }
        .correlation-graph { background: #1a1a2e; border-radius: 12px; padding: 20px; min-height: 300px; }
        .empty { text-align: center; padding: 60px 20px; color: #666; }
        .empty h2 { color: #888; margin-bottom: 10px; }
    </style>
</head>
<body>
    <div class="header">
        <h1>r3con Dashboard</h1>
        <span class="version">v8.0.0</span>
    </div>
    <div class="container">
        <div class="grid" id="stats-grid">
            <div class="card">
                <h3>Total Scans</h3>
                <div class="value" id="stat-scans">0</div>
                <div class="label">Analyses lancées</div>
            </div>
            <div class="card">
                <h3>Findings</h3>
                <div class="value" id="stat-findings">0</div>
                <div class="label">Vulnérabilités détectées</div>
            </div>
            <div class="card">
                <h3>Critical</h3>
                <div class="value severity-critical" id="stat-critical">0</div>
                <div class="label">Critiques</div>
            </div>
            <div class="card">
                <h3>High</h3>
                <div class="value severity-high" id="stat-high">0</div>
                <div class="label">Élevées</div>
            </div>
        </div>

        <div class="card">
            <h3>Nouvelle Analyse</h3>
            <div style="display: grid; grid-template-columns: 1fr 200px 150px; gap: 15px; margin-top: 15px;">
                <div class="form-group">
                    <label>Cible (fichier, URL, APK...)</label>
                    <input type="text" class="input" id="scan-target" placeholder="/path/to/target">
                </div>
                <div class="form-group">
                    <label>Profil</label>
                    <select class="input" id="scan-profile">
                        <option value="auto">Auto</option>
                        <option value="quick">Quick</option>
                        <option value="deep">Deep</option>
                        <option value="binary">Binary</option>
                        <option value="source">Source</option>
                        <option value="apk">APK</option>
                        <option value="firmware">Firmware</option>
                        <option value="network">Network</option>
                    </select>
                </div>
                <div class="form-group">
                    <label>&nbsp;</label>
                    <button class="btn" onclick="startScan()" style="width: 100%;">Lancer</button>
                </div>
            </div>
            <div class="progress-bar" id="scan-progress" style="display: none;">
                <div class="progress-fill" id="scan-progress-fill" style="width: 0%"></div>
            </div>
        </div>

        <div class="tabs">
            <div class="tab active" onclick="switchTab('findings')">Findings</div>
            <div class="tab" onclick="switchTab('correlations')">Corrélations</div>
            <div class="tab" onclick="switchTab('history')">Historique</div>
        </div>

        <div id="tab-findings" class="tab-content active">
            <div class="card">
                <h3>Findings Récents</h3>
                <table class="findings-table">
                    <thead>
                        <tr>
                            <th>Sévérité</th>
                            <th>Type</th>
                            <th>Description</th>
                            <th>Fichier</th>
                            <th>Score</th>
                        </tr>
                    </thead>
                    <tbody id="findings-body">
                        <tr><td colspan="5" class="empty">Aucun finding</td></tr>
                    </tbody>
                </table>
            </div>
        </div>

        <div id="tab-correlations" class="tab-content">
            <div class="card">
                <h3>Corrélations Cross-Domain</h3>
                <div class="correlation-graph">
                    <div class="empty">
                        <h2>Aucune corrélation</h2>
                        <p>Lancez une analyse multi-domaines pour voir les corrélations</p>
                    </div>
                </div>
            </div>
        </div>

        <div id="tab-history" class="tab-content">
            <div class="card">
                <h3>Historique des Scans</h3>
                <table class="findings-table">
                    <thead>
                        <tr>
                            <th>ID</th>
                            <th>Cible</th>
                            <th>Profil</th>
                            <th>Statut</th>
                            <th>Date</th>
                        </tr>
                    </thead>
                    <tbody id="history-body">
                        <tr><td colspan="5" class="empty">Aucun scan</td></tr>
                    </tbody>
                </table>
            </div>
        </div>
    </div>

    <script>
        let currentTab = 'findings';
        let scanHistory = [];
        let findings = [];

        function switchTab(tab) {
            currentTab = tab;
            document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
            document.querySelectorAll('.tab-content').forEach(t => t.classList.remove('active'));
            event.target.classList.add('active');
            document.getElementById('tab-' + tab).classList.add('active');
        }

        function startScan() {
            const target = document.getElementById('scan-target').value;
            const profile = document.getElementById('scan-profile').value;
            if (!target) { alert('Veuillez entrer une cible'); return; }

            document.getElementById('scan-progress').style.display = 'block';
            document.getElementById('scan-progress-fill').style.width = '30%';

            fetch('/api/scan?target=' + encodeURIComponent(target) + '&profile=' + profile)
                .then(r => r.json())
                .then(data => {
                    document.getElementById('scan-progress-fill').style.width = '100%';
                    setTimeout(() => {
                        document.getElementById('scan-progress').style.display = 'none';
                        document.getElementById('scan-progress-fill').style.width = '0%';
                    }, 1000);
                    loadStats();
                    loadFindings();
                })
                .catch(err => alert('Erreur: ' + err));
        }

        function loadStats() {
            fetch('/api/stats')
                .then(r => r.json())
                .then(data => {
                    document.getElementById('stat-scans').textContent = data.scans || 0;
                    document.getElementById('stat-findings').textContent = data.findings || 0;
                    document.getElementById('stat-critical').textContent = data.critical || 0;
                    document.getElementById('stat-high').textContent = data.high || 0;
                });
        }

        function loadFindings() {
            fetch('/api/findings')
                .then(r => r.json())
                .then(data => {
                    findings = data.findings || [];
                    const tbody = document.getElementById('findings-body');
                    if (findings.length === 0) {
                        tbody.innerHTML = '<tr><td colspan="5" class="empty">Aucun finding</td></tr>';
                        return;
                    }
                    tbody.innerHTML = findings.map(f => {
                        const sev = (f.severity || 'low').toLowerCase();
                        return '<tr>' +
                            '<td><span class="badge badge-' + sev + '">' + sev.toUpperCase() + '</span></td>' +
                            '<td>' + (f.type || '') + '</td>' +
                            '<td>' + (f.description || '').substring(0, 80) + '</td>' +
                            '<td>' + (f.file || '') + '</td>' +
                            '<td>' + (f.score || 0) + '</td>' +
                        '</tr>';
                    }).join('');
                });
        }

        // Auto-refresh
        setInterval(loadStats, 5000);
        loadStats();
        loadFindings();
    </script>
</body>
</html>"""

    def _get_stats(self) -> dict:
        """Retourne les statistiques du dashboard."""
        return {"scans": 0, "findings": 0, "critical": 0, "high": 0}

    def _get_findings(self) -> dict:
        """Retrouve les findings récents."""
        return {"findings": []}

    def _handle_scan(self, params: dict) -> None:
        """Gère une demande de scan."""
        target = params.get("target", [""])[0]
        profile = params.get("profile", ["auto"])[0]
        # TODO: intégration avec l'orchestrateur
        self._send_json({"status": "pending", "target": target, "profile": profile})


def start_dashboard(host: str = "127.0.0.1", port: int = 3000) -> HTTPServer:
    """Démarre le dashboard web."""
    server = HTTPServer((host, port), DashboardHandler)
    print(f"r3con Dashboard started on http://{host}:{port}")
    return server
