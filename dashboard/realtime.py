"""Real-time Dashboard v8.6.0
Dashboard web temps réel avec WebSocket pour actualisation live.

Fonctionnalités :
- WebSocket pour notifications temps réel
- Actualisation automatique des findings
- Statistiques en direct
- Alertes instantanées
"""
from __future__ import annotations

import json
import time
import threading
from typing import Any, Dict, List, Optional, Set
from dataclasses import dataclass, field
from enum import Enum


class EventType(Enum):
    SCAN_STARTED = "scan_started"
    SCAN_COMPLETED = "scan_completed"
    FINDING_DETECTED = "finding_detected"
    ALERT_TRIGGERED = "alert_triggered"
    STATS_UPDATED = "stats_updated"


@dataclass
class DashboardEvent:
    """Événement du dashboard."""
    event_type: EventType
    data: Dict[str, Any]
    timestamp: float = 0.0

    def __post_init__(self):
        if self.timestamp == 0.0:
            self.timestamp = time.time()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "type": self.event_type.value,
            "data": self.data,
            "timestamp": self.timestamp,
        }


class RealtimeDashboard:
    """Dashboard temps réel avec WebSocket."""

    def __init__(self):
        self.clients: Set[Any] = set()
        self.events: List[DashboardEvent] = []
        self._lock = threading.Lock()
        self._running = False
        self._broadcast_thread: Optional[threading.Thread] = None

    def add_client(self, client: Any) -> None:
        """Ajoute un client WebSocket."""
        with self._lock:
            self.clients.add(client)

    def remove_client(self, client: Any) -> None:
        """Supprime un client WebSocket."""
        with self._lock:
            self.clients.discard(client)

    def broadcast(self, event: DashboardEvent) -> None:
        """Diffuse un événement à tous les clients."""
        with self._lock:
            self.events.append(event)
            # Garde seulement les 1000 derniers événements
            if len(self.events) > 1000:
                self.events = self.events[-1000:]

            # Diffuse à tous les clients
            disconnected = set()
            for client in self.clients:
                try:
                    self._send_to_client(client, event)
                except Exception:
                    disconnected.add(client)

            # Supprime les clients déconnectés
            self.clients -= disconnected

    def _send_to_client(self, client: Any, event: DashboardEvent) -> None:
        """Envoie un événement à un client."""
        # Pour WebSocket réel, on utiliserait send()
        # Pour l'instant, on stocke dans une queue
        if hasattr(client, 'put'):
            client.put(event.to_dict())
        elif hasattr(client, 'send'):
            client.send(json.dumps(event.to_dict()))

    def notify_scan_started(self, target: str, profile: str) -> None:
        """Notifie le démarrage d'un scan."""
        self.broadcast(DashboardEvent(
            event_type=EventType.SCAN_STARTED,
            data={"target": target, "profile": profile},
        ))

    def notify_scan_completed(self, target: str, findings_count: int, duration_ms: float) -> None:
        """Notifie la fin d'un scan."""
        self.broadcast(DashboardEvent(
            event_type=EventType.SCAN_COMPLETED,
            data={
                "target": target,
                "findings_count": findings_count,
                "duration_ms": duration_ms,
            },
        ))

    def notify_finding(self, finding: Dict) -> None:
        """Notifie un nouveau finding."""
        self.broadcast(DashboardEvent(
            event_type=EventType.FINDING_DETECTED,
            data={"finding": finding},
        ))

    def notify_alert(self, alert: Dict) -> None:
        """Notifie une alerte."""
        self.broadcast(DashboardEvent(
            event_type=EventType.ALERT_TRIGGERED,
            data={"alert": alert},
        ))

    def get_recent_events(self, count: int = 50) -> List[Dict]:
        """Retourne les événements récents."""
        with self._lock:
            return [e.to_dict() for e in self.events[-count:]]

    def get_stats(self) -> Dict[str, Any]:
        """Retourne les statistiques du dashboard."""
        with self._lock:
            # Compte les événements par type
            event_counts = {}
            for e in self.events:
                type_name = e.event_type.value
                event_counts[type_name] = event_counts.get(type_name, 0) + 1

            return {
                "connected_clients": len(self.clients),
                "total_events": len(self.events),
                "event_counts": event_counts,
                "running": self._running,
            }

    def start(self) -> None:
        """Démarre le dashboard temps réel."""
        self._running = True

    def stop(self) -> None:
        """Arrête le dashboard temps réel."""
        self._running = False
        with self._lock:
            self.clients.clear()


class DashboardWebSocketHandler:
    """Handler WebSocket pour le dashboard."""

    def __init__(self, dashboard: RealtimeDashboard):
        self.dashboard = dashboard

    def handle_connect(self, client: Any) -> None:
        """Gère une nouvelle connexion WebSocket."""
        self.dashboard.add_client(client)

    def handle_disconnect(self, client: Any) -> None:
        """Gère une déconnexion WebSocket."""
        self.dashboard.remove_client(client)

    def handle_message(self, client: Any, message: str) -> None:
        """Gère un message WebSocket."""
        try:
            data = json.loads(message)
            action = data.get("action")

            if action == "get_events":
                events = self.dashboard.get_recent_events(data.get("count", 50))
                self._send_to_client(client, {"type": "events", "data": events})
            elif action == "get_stats":
                stats = self.dashboard.get_stats()
                self._send_to_client(client, {"type": "stats", "data": stats})
        except json.JSONDecodeError:
            pass

    def _send_to_client(self, client: Any, data: Dict) -> None:
        """Envoie des données à un client."""
        if hasattr(client, 'put'):
            client.put(data)
        elif hasattr(client, 'send'):
            client.send(json.dumps(data))
