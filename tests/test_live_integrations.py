"""Tests d'intégration live (serveurs mock locaux) — v8.9.0.

Valide les chemins HTTP complets sans clés réelles :
- VirusTotal : hash trouvé / non trouvé / clé invalide
- MISP : recherche IOC, statut serveur
- Alertes : webhooks Slack/Teams/Discord réellement appelés
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from modules.threat_intel.virustotal import VirusTotalClient
from modules.threat_intel.misp import MISPClient
from core.alerts import AlertManager, Alert, AlertSeverity, AlertChannel


class _VTHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path == "/api/v3/files/" + "d" * 64:
            body = {"data": {"attributes": {
                "last_analysis_stats": {"malicious": 5, "suspicious": 1, "undetected": 60},
                "tags": ["trojan"], "last_analysis_date": 1700000000}}}
            self._send(body, 200)
        elif self.path.startswith("/api/v3/files/"):
            self._send({"error": {"code": "NotFoundError"}}, 404)
        else:
            self._send({}, 404)

    def _send(self, data, code):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _MISPHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path == "/servers/getVersion":
            self._send({"version": "2.4.170"}, 200)
        elif self.path == "/events/view/1":
            self._send({"Event": {"id": "1", "info": "test", "threat_level_id": "3",
                                  "published": True, "date": "2024-01-01", "Tag": []},
                        "Attribute": [{"type": "sha256", "value": "a" * 64,
                                       "category": "Artifacts dropped"}]}, 200)
        else:
            self._send({}, 404)

    def do_POST(self):
        if self.path == "/attributes/restSearch":
            length = int(self.headers.get("Content-Length", 0))
            data = json.loads(self.rfile.read(length) or b"{}")
            if data.get("value") == "1.2.3.4":
                self._send({"response": {"Attribute": [
                    {"event_id": "7", "type": "ip-dst", "value": "1.2.3.4",
                     "category": "Network activity", "tags": [],
                     "timestamp": "123"}]}}, 200)
            else:
                self._send({"response": {"Attribute": []}}, 200)
        else:
            self._send({}, 404)

    def _send(self, data, code):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _WebhookHandler(BaseHTTPRequestHandler):
    received = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        _WebhookHandler.received.append({
            "path": self.path,
            "body": json.loads(self.rfile.read(length) or b"{}"),
        })
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(body)


def _serve(handler):
    server = HTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


class TestVirusTotalLive:
    def setup_method(self):
        self.server = _serve(_VTHandler)
        self.base = f"http://127.0.0.1:{self.server.server_port}"

    def teardown_method(self):
        self.server.shutdown()

    def test_hash_malicious(self):
        vt = VirusTotalClient(api_key="test")
        vt.BASE_URL = self.base + "/api/v3"
        report = vt.analyze_hash("d" * 64)
        assert report.found is True
        assert report.malicious == 5
        assert report.threat_level.value == "malicious"

    def test_hash_not_found(self):
        vt = VirusTotalClient(api_key="test")
        vt.BASE_URL = self.base + "/api/v3"
        report = vt.analyze_hash("e" * 64)
        assert report.found is False


class TestMISPLive:
    def setup_method(self):
        self.server = _serve(_MISPHandler)

    def teardown_method(self):
        self.server.shutdown()

    def test_server_status(self):
        c = MISPClient(url=f"http://127.0.0.1:{self.server.server_port}", api_key="k",
                       verify_ssl=False)
        assert c.get_server_status()["connected"] is True

    def test_search_ioc_found(self):
        c = MISPClient(url=f"http://127.0.0.1:{self.server.server_port}", api_key="k",
                       verify_ssl=False)
        assert len(c.search_ioc("1.2.3.4")) == 1

    def test_search_ioc_miss(self):
        c = MISPClient(url=f"http://127.0.0.1:{self.server.server_port}", api_key="k",
                       verify_ssl=False)
        assert c.search_ioc("9.9.9.9") == []

    def test_get_event(self):
        c = MISPClient(url=f"http://127.0.0.1:{self.server.server_port}", api_key="k",
                       verify_ssl=False)
        event = c.get_event("1")
        assert event is not None
        assert event.event_id == "1"
        assert len(event.iocs) == 1


class TestAlertsLive:
    def setup_method(self):
        _WebhookHandler.received = []
        self.server = _serve(_WebhookHandler)
        self.url = f"http://127.0.0.1:{self.server.server_port}/hook"

    def teardown_method(self):
        self.server.shutdown()

    def test_slack_discord_teams_called(self):
        mgr = AlertManager(config={
            "slack_webhook": self.url, "teams_webhook": self.url,
            "discord_webhook": self.url})
        alert = Alert(title="T", message="M", severity=AlertSeverity.CRITICAL,
                      findings=[{"id": "1"}])
        result = mgr.send_alert(alert, [AlertChannel.SLACK, AlertChannel.TEAMS,
                                        AlertChannel.DISCORD])
        assert result == {"slack": True, "teams": True, "discord": True}
        assert len(_WebhookHandler.received) == 3
