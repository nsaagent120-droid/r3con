"""REST API Server v8.0.0
API REST pour intégration CI/CD, dashboard et outils externes.

Endpoints :
- POST /api/v1/scan     → Lance une analyse
- GET  /api/v1/status    → Statut d'une analyse
- GET  /api/v1/report    → Récupère un rapport
- GET  /api/v1/findings  → Liste les findings
- GET  /api/v1/health    → Santé du service
"""
from __future__ import annotations

import json
import threading
import time
import uuid
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlparse, parse_qs


class ScanJob:
    """Job d'analyse asynchrone."""

    def __init__(self, target: str, profile: str = "auto", options: Optional[Dict] = None):
        self.id = str(uuid.uuid4())[:8]
        self.target = target
        self.profile = profile
        self.options = options or {}
        self.status = "pending"  # pending, running, completed, failed
        self.result: Optional[Dict] = None
        self.error: Optional[str] = None
        self.created_at = time.time()
        self.completed_at: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "target": self.target,
            "profile": self.profile,
            "status": self.status,
            "result": self.result,
            "error": self.error,
            "created_at": self.created_at,
            "completed_at": self.completed_at,
        }


class ScanManager:
    """Gestionnaire de jobs d'analyse."""

    def __init__(self):
        self.jobs: Dict[str, ScanJob] = {}

    def create_job(self, target: str, profile: str = "auto", options: Optional[Dict] = None) -> ScanJob:
        job = ScanJob(target, profile, options)
        self.jobs[job.id] = job
        return job

    def get_job(self, job_id: str) -> Optional[ScanJob]:
        return self.jobs.get(job_id)

    def run_job(self, job_id: str) -> None:
        """Exécute un job en arrière-plan."""
        job = self.jobs.get(job_id)
        if not job:
            return

        job.status = "running"

        try:
            from modules.orchestration.unified import UnifiedOrchestrator

            overrides = {
                "analysis.timeout": job.options.get("timeout", 120),
                "analysis.cache_enabled": job.options.get("cache", True),
            }
            orchestrator = UnifiedOrchestrator(
                target=job.target,
                profile=job.profile,
                **overrides,
            )
            result = orchestrator.run()
            # Hooks d'extension publics (no-op sans extension chargée).
            try:
                from core import extensions as ext
                result = ext.emit("analysis.after", result) or result
                if isinstance(result, dict) and isinstance(result.get("findings"), list):
                    enriched = ext.emit("findings.enrich", result["findings"])
                    if enriched is not None:
                        result["findings"] = enriched
            except Exception:
                pass
            job.result = result
            job.status = "completed"
        except Exception as exc:
            job.error = str(exc)[:500]
            job.status = "failed"

        job.completed_at = time.time()

    def list_jobs(self) -> list:
        return [j.to_dict() for j in self.jobs.values()]


class APIHandler(BaseHTTPRequestHandler):
    """Handler HTTP pour l'API REST."""

    scan_manager = ScanManager()

    def log_message(self, format, *args):
        """Supprime les logs par défaut."""
        pass

    def _send_json(self, data: Any, status: int = 200) -> None:
        body = json.dumps(data, ensure_ascii=False, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/v1/health":
            self._send_json({"status": "ok", "version": "8.0.0"})
        elif path == "/api/v1/status":
            self._send_json({"jobs": self.scan_manager.list_jobs()})
        elif path.startswith("/api/v1/report/"):
            job_id = path.split("/")[-1]
            job = self.scan_manager.get_job(job_id)
            if job and job.result:
                self._send_json(job.result)
            else:
                self._send_json({"error": "not found"}, 404)
        elif path.startswith("/api/v1/findings/"):
            job_id = path.split("/")[-1]
            job = self.scan_manager.get_job(job_id)
            if job and job.result:
                findings = job.result.get("findings", [])
                self._send_json({"findings": findings, "count": len(findings)})
            else:
                self._send_json({"error": "not found"}, 404)
        else:
            self._send_json({"error": "not found"}, 404)

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/v1/scan":
            content_length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_length).decode("utf-8")
            try:
                data = json.loads(body)
            except json.JSONDecodeError:
                self._send_json({"error": "invalid JSON"}, 400)
                return

            target = data.get("target")
            if not target:
                self._send_json({"error": "target required"}, 400)
                return

            profile = data.get("profile", "auto")
            options = data.get("options", {})

            job = self.scan_manager.create_job(target, profile, options)

            # Lance en arrière-plan
            thread = threading.Thread(target=self.scan_manager.run_job, args=(job.id,))
            thread.daemon = True
            thread.start()

            self._send_json({"job_id": job.id, "status": "pending"}, 202)
        else:
            self._send_json({"error": "not found"}, 404)


def start_api_server(host: str = "127.0.0.1", port: int = 8080) -> HTTPServer:
    """Démarre le serveur API REST."""
    server = HTTPServer((host, port), APIHandler)
    print(f"r3con API server started on http://{host}:{port}")
    print(f"Endpoints:")
    print(f"  POST /api/v1/scan     - Launch scan")
    print(f"  GET  /api/v1/status    - List jobs")
    print(f"  GET  /api/v1/report/:id - Get report")
    print(f"  GET  /api/v1/findings/:id - Get findings")
    print(f"  GET  /api/v1/health    - Health check")
    return server
