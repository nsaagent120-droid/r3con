"""Configuration Threat Intel v8.11.0
Construit les clients VT/MISP/alertes depuis config + variables d'environnement.

Variables supportées :
- R3CON_VT_API_KEY / threat_intel.virustotal_api_key
- R3CON_MISP_URL, R3CON_MISP_KEY / threat_intel.misp_url, threat_intel.misp_key
- R3CON_SLACK_WEBHOOK, R3CON_TEAMS_WEBHOOK, R3CON_DISCORD_WEBHOOK
"""
from __future__ import annotations

import os
from typing import Any, Dict, Optional


def _from_env_or_config(config: Optional[Dict], env_key: str,
                        *config_path: str) -> Optional[str]:
    """Lit env d'abord, puis config."""
    value = os.environ.get(env_key)
    if value:
        return value
    node: Any = config or {}
    for part in config_path:
        if not isinstance(node, dict):
            return None
        node = node.get(part)
    return node if isinstance(node, str) and node else None


def build_threat_clients(config: Optional[Dict] = None) -> Dict[str, Any]:
    """Construit les clients threat intel disponibles (sans jamais lever)."""
    clients: Dict[str, Any] = {"virustotal": None, "misp": None, "alerts": None}

    vt_key = _from_env_or_config(config, "R3CON_VT_API_KEY",
                                 "threat_intel", "virustotal_api_key")
    if vt_key:
        try:
            from modules.threat_intel.virustotal import VirusTotalClient
            clients["virustotal"] = VirusTotalClient(api_key=vt_key)
        except Exception:
            clients["virustotal"] = None

    misp_url = _from_env_or_config(config, "R3CON_MISP_URL", "threat_intel", "misp_url")
    misp_key = _from_env_or_config(config, "R3CON_MISP_KEY", "threat_intel", "misp_key")
    if misp_url and misp_key:
        try:
            from modules.threat_intel.misp import MISPClient
            clients["misp"] = MISPClient(url=misp_url, api_key=misp_key)
        except Exception:
            clients["misp"] = None

    webhooks = {
        "slack_webhook": os.environ.get("R3CON_SLACK_WEBHOOK"),
        "teams_webhook": os.environ.get("R3CON_TEAMS_WEBHOOK"),
        "discord_webhook": os.environ.get("R3CON_DISCORD_WEBHOOK"),
    }
    if any(webhooks.values()):
        try:
            from core.alerts import AlertManager
            clients["alerts"] = AlertManager(config=webhooks)
        except Exception:
            clients["alerts"] = None

    return clients


def threat_status(config: Optional[Dict] = None) -> Dict[str, Any]:
    """Statut de configuration (sans exposer les secrets)."""
    clients = build_threat_clients(config)
    status = {}
    for name, client in clients.items():
        status[name] = {
            "configured": client is not None,
        }
    if clients["misp"] is not None:
        try:
            status["misp"]["server"] = clients["misp"].get_server_status()
        except Exception as exc:
            status["misp"]["server"] = {"connected": False, "error": str(exc)[:100]}
    return status
