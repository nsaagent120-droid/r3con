"""Alert System v8.3.0
Notifications automatiques pour Slack, Teams, Discord, email.

Fonctionnalités :
- Alertes Slack (webhook)
- Alertes Microsoft Teams (webhook)
- Alertes Discord (webhook)
- Alertes email (SMTP)
- Filtrage par sévérité
- Templates personnalisables
"""
from __future__ import annotations

import json
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from typing import Any, Dict, List, Optional
from dataclasses import dataclass, field
from enum import Enum


class AlertSeverity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class AlertChannel(Enum):
    SLACK = "slack"
    TEAMS = "teams"
    DISCORD = "discord"
    EMAIL = "email"


@dataclass
class Alert:
    """Alerte de sécurité."""
    title: str
    message: str
    severity: AlertSeverity
    findings: List[Dict] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    timestamp: str = ""


class AlertManager:
    """Gestionnaire d'alertes."""

    def __init__(self, config: Optional[Dict] = None):
        self.config = config or {}
        self.webhooks = {
            AlertChannel.SLACK: self.config.get("slack_webhook"),
            AlertChannel.TEAMS: self.config.get("teams_webhook"),
            AlertChannel.DISCORD: self.config.get("discord_webhook"),
        }
        self.email_config = self.config.get("email", {})

    def send_alert(self, alert: Alert, channels: List[AlertChannel] = None) -> Dict[str, bool]:
        """Envoie une alerte sur les canaux spécifiés."""
        if channels is None:
            channels = [AlertChannel.SLACK, AlertChannel.TEAMS]

        results = {}
        for channel in channels:
            if channel == AlertChannel.SLACK:
                results["slack"] = self._send_slack(alert)
            elif channel == AlertChannel.TEAMS:
                results["teams"] = self._send_teams(alert)
            elif channel == AlertChannel.DISCORD:
                results["discord"] = self._send_discord(alert)
            elif channel == AlertChannel.EMAIL:
                results["email"] = self._send_email(alert)

        return results

    def send_findings_alert(self, findings: List[Dict], min_severity: AlertSeverity = AlertSeverity.HIGH) -> Dict[str, bool]:
        """Envoie une alerte pour des findings."""
        # Filtre par sévérité
        severity_order = {
            AlertSeverity.CRITICAL: 4,
            AlertSeverity.HIGH: 3,
            AlertSeverity.MEDIUM: 2,
            AlertSeverity.LOW: 1,
            AlertSeverity.INFO: 0,
        }
        min_level = severity_order.get(min_severity, 3)

        filtered = []
        for f in findings:
            sev = f.get("severity", "info").lower()
            alert_sev = AlertSeverity(sev) if sev in [s.value for s in AlertSeverity] else AlertSeverity.INFO
            if severity_order.get(alert_sev, 0) >= min_level:
                filtered.append(f)

        if not filtered:
            return {"sent": False, "reason": "no_findings_above_threshold"}

        # Construit le message
        critical_count = len([f for f in filtered if f.get("severity") == "critical"])
        high_count = len([f for f in filtered if f.get("severity") == "high"])

        title = f"r3con Security Alert: {len(filtered)} finding(s)"
        message = f"Found {len(filtered)} security issues:\n"
        message += f"- Critical: {critical_count}\n"
        message += f"- High: {high_count}\n\n"

        for f in filtered[:10]:
            sev = f.get("severity", "unknown").upper()
            msg = f.get("description", "")[:100]
            message += f"[{sev}] {msg}\n"

        alert = Alert(
            title=title,
            message=message,
            severity=AlertSeverity.CRITICAL if critical_count > 0 else AlertSeverity.HIGH,
            findings=filtered,
        )

        return self.send_alert(alert)

    def _send_slack(self, alert: Alert) -> bool:
        """Envoie une alerte Slack."""
        webhook_url = self.webhooks.get(AlertChannel.SLACK)
        if not webhook_url:
            return False

        try:
            import requests

            color = {
                AlertSeverity.CRITICAL: "#ff4757",
                AlertSeverity.HIGH: "#ff6348",
                AlertSeverity.MEDIUM: "#ffa502",
                AlertSeverity.LOW: "#2ed573",
                AlertSeverity.INFO: "#747d8c",
            }.get(alert.severity, "#747d8c")

            payload = {
                "attachments": [
                    {
                        "color": color,
                        "title": alert.title,
                        "text": alert.message,
                        "fields": [
                            {
                                "title": "Severity",
                                "value": alert.severity.value,
                                "short": True,
                            },
                            {
                                "title": "Findings",
                                "value": str(len(alert.findings)),
                                "short": True,
                            },
                        ],
                        "footer": "r3con Security",
                        "ts": alert.timestamp,
                    }
                ]
            }

            response = requests.post(webhook_url, json=payload, timeout=10)
            return response.status_code == 200
        except Exception:
            return False

    def _send_teams(self, alert: Alert) -> bool:
        """Envoie une alerte Microsoft Teams."""
        webhook_url = self.webhooks.get(AlertChannel.TEAMS)
        if not webhook_url:
            return False

        try:
            import requests

            color = {
                AlertSeverity.CRITICAL: "ff4757",
                AlertSeverity.HIGH: "ff6348",
                AlertSeverity.MEDIUM: "ffa502",
                AlertSeverity.LOW: "2ed573",
                AlertSeverity.INFO: "747d8c",
            }.get(alert.severity, "747d8c")

            payload = {
                "@type": "MessageCard",
                "@context": "https://schema.org/extensions",
                "themeColor": color,
                "summary": alert.title,
                "sections": [
                    {
                        "activityTitle": alert.title,
                        "activityText": alert.message,
                        "facts": [
                            {"name": "Severity", "value": alert.severity.value},
                            {"name": "Findings", "value": str(len(alert.findings))},
                        ],
                    }
                ],
            }

            response = requests.post(webhook_url, json=payload, timeout=10)
            return response.status_code == 200
        except Exception:
            return False

    def _send_discord(self, alert: Alert) -> bool:
        """Envoie une alerte Discord."""
        webhook_url = self.webhooks.get(AlertChannel.DISCORD)
        if not webhook_url:
            return False

        try:
            import requests

            color = {
                AlertSeverity.CRITICAL: 0xff4757,
                AlertSeverity.HIGH: 0xff6348,
                AlertSeverity.MEDIUM: 0xffa502,
                AlertSeverity.LOW: 0x2ed573,
                AlertSeverity.INFO: 0x747d8c,
            }.get(alert.severity, 0x747d8c)

            payload = {
                "embeds": [
                    {
                        "title": alert.title,
                        "description": alert.message,
                        "color": color,
                        "fields": [
                            {"name": "Severity", "value": alert.severity.value, "inline": True},
                            {"name": "Findings", "value": str(len(alert.findings)), "inline": True},
                        ],
                        "footer": {"text": "r3con Security"},
                    }
                ]
            }

            response = requests.post(webhook_url, json=payload, timeout=10)
            return response.status_code == 200
        except Exception:
            return False

    def _send_email(self, alert: Alert) -> bool:
        """Envoie une alerte email."""
        if not self.email_config:
            return False

        try:
            smtp_host = self.email_config.get("smtp_host", "localhost")
            smtp_port = self.email_config.get("smtp_port", 587)
            smtp_user = self.email_config.get("smtp_user")
            smtp_pass = self.email_config.get("smtp_pass")
            from_addr = self.email_config.get("from", "r3con@localhost")
            to_addr = self.email_config.get("to", "admin@localhost")

            msg = MIMEMultipart()
            msg["From"] = from_addr
            msg["To"] = to_addr
            msg["Subject"] = alert.title

            body = f"""
            <html>
            <body>
                <h2>{alert.title}</h2>
                <p><strong>Severity:</strong> {alert.severity.value}</p>
                <p><strong>Findings:</strong> {len(alert.findings)}</p>
                <hr>
                <pre>{alert.message}</pre>
            </body>
            </html>
            """
            msg.attach(MIMEText(body, "html"))

            with smtplib.SMTP(smtp_host, smtp_port) as server:
                server.starttls()
                if smtp_user and smtp_pass:
                    server.login(smtp_user, smtp_pass)
                server.send_message(msg)

            return True
        except Exception:
            return False
