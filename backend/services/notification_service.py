"""
backend/services/notification_service.py

Real-time WebSocket + outbound webhook (Slack / Teams / PagerDuty / Generic JSON)
and optional SMTP alerting for NetrIQ SOC incidents and autonomous quarantine events.
"""

import asyncio
import ipaddress
import os
import smtplib
import socket
import urllib.parse
from email.message import EmailMessage
from typing import Any, Dict, Optional

import httpx

from backend.config.security import is_production_env
from backend.utils.logger import get_logger
from backend.websocket.broadcaster import broadcaster
from backend.websocket.events import NewIncidentEvent, QuarantineActionEvent

logger = get_logger(__name__)


def _validate_webhook_url(raw_url: str) -> Optional[str]:
    url = (raw_url or "").strip()
    if not url:
        return None
    try:
        parsed = urllib.parse.urlparse(url)
    except Exception:
        return None
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return None
    allow_insecure = os.getenv("NETRIQ_ALLOW_INSECURE_WEBHOOKS", "false").strip().lower() in ("true", "1", "yes")
    if is_production_env() and scheme != "https" and not allow_insecure:
        logger.warning("[NotificationService] Rejected non-HTTPS alert webhook URL in production.")
        return None
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return None
    if (
        host in ("localhost", "169.254.169.254", "metadata.google.internal", "metadata.azure.internal")
        or host.endswith((".local", ".internal", ".localhost"))
    ):
        return None

    def _is_disallowed_ip(ip_obj: ipaddress._BaseAddress) -> bool:
        if ip_obj.is_link_local or ip_obj.is_unspecified or ip_obj.is_multicast or ip_obj.is_reserved:
            return True
        if is_production_env() and (ip_obj.is_private or ip_obj.is_loopback) and not allow_insecure:
            return True
        return False

    try:
        ip_obj = ipaddress.ip_address(host)
        if _is_disallowed_ip(ip_obj):
            return None
    except ValueError:
        try:
            addr_infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            for info in addr_infos:
                resolved_ip_raw = info[4][0].split("%")[0]
                if _is_disallowed_ip(ipaddress.ip_address(resolved_ip_raw)):
                    return None
        except socket.gaierror:
            pass
    return url


class NotificationService:
    def get_alerting_status(self) -> Dict[str, bool]:
        webhook_url = _validate_webhook_url(os.getenv("NETRIQ_ALERT_WEBHOOK_URL", ""))
        smtp_host = (os.getenv("SMTP_HOST") or "").strip()
        smtp_to = (os.getenv("ALERT_EMAIL_TO") or "").strip()
        return {
            "webhook_configured": bool(webhook_url),
            "smtp_configured": bool(smtp_host and smtp_to),
        }

    async def notify_new_incident(self, incident: Dict[str, Any]):
        """Triggers in-app WebSocket and configured external webhook/email alerts for a new incident."""
        logger.info(f"Triggering notifications for new incident {incident.get('id')}")

        # 1. In-App WebSocket Notification
        event = NewIncidentEvent(payload=incident)
        await broadcaster.publish(event)

        # 2. Outbound Webhook & Optional SMTP (non-blocking background delivery)
        await self._dispatch_external_alerts(
            event_type="incident_created",
            severity=str(incident.get("severity", "HIGH")),
            title=str(incident.get("title", "NetrIQ Security Incident")),
            summary=str(incident.get("description") or incident.get("title") or ""),
            details={
                "incident_id": incident.get("id"),
                "tenant_id": incident.get("tenant_id", "default"),
                "src_ip": incident.get("src_ip"),
                "attack_chain": incident.get("attack_chain", []),
            },
        )

    async def notify_quarantine_action(self, ip_address: str, reason: str):
        """Triggers alerts when a device is quarantined."""
        event = QuarantineActionEvent(payload={"ip": ip_address, "reason": reason})
        await broadcaster.publish(event)
        await self._dispatch_external_alerts(
            event_type="device_quarantined",
            severity="CRITICAL",
            title=f"Host Containment Triggered ({ip_address})",
            summary=reason,
            details={"ip": ip_address, "reason": reason},
        )

    async def send_webhook_alert(self, payload: Dict[str, Any]) -> bool:
        """Sends a structured JSON/Slack-compatible webhook notification."""
        webhook_url = _validate_webhook_url(os.getenv("NETRIQ_ALERT_WEBHOOK_URL", ""))
        if not webhook_url:
            return False
        headers = {"Content-Type": "application/json"}
        secret_token = (os.getenv("NETRIQ_ALERT_WEBHOOK_TOKEN") or "").strip()
        if secret_token:
            headers["Authorization"] = f"Bearer {secret_token}"
        body = {
            "text": f"[{payload.get('severity', 'INFO')}] {payload.get('title', 'NetrIQ Alert')}: {payload.get('summary', '')}",
            **payload,
        }
        try:
            async with httpx.AsyncClient(timeout=httpx.Timeout(3.0, connect=1.5), follow_redirects=False) as client:
                resp = await client.post(webhook_url, json=body, headers=headers)
                resp.raise_for_status()
            return True
        except Exception as err:
            logger.warning(f"[NotificationService] Outbound webhook delivery failed: {err}")
            return False

    def _send_email_blocking(self, subject: str, body_text: str) -> bool:
        smtp_host = (os.getenv("SMTP_HOST") or "").strip()
        smtp_to = (os.getenv("ALERT_EMAIL_TO") or "").strip()
        if not smtp_host or not smtp_to:
            return False
        smtp_port = int(os.getenv("SMTP_PORT", "587"))
        smtp_user = (os.getenv("SMTP_USER") or "").strip()
        smtp_pass = (os.getenv("SMTP_PASSWORD") or "").strip()
        smtp_from = (os.getenv("SMTP_FROM") or smtp_user or "netriq-alerts@localhost").strip()
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = smtp_from
        msg["To"] = smtp_to
        msg.set_content(body_text)
        try:
            with smtplib.SMTP(smtp_host, smtp_port, timeout=4) as server:
                if smtp_port in (587, 465):
                    try:
                        server.starttls()
                    except Exception:
                        pass
                if smtp_user and smtp_pass:
                    server.login(smtp_user, smtp_pass)
                server.send_message(msg)
            return True
        except Exception as err:
            logger.warning(f"[NotificationService] SMTP email alert failed: {err}")
            return False

    async def _dispatch_external_alerts(
        self,
        *,
        event_type: str,
        severity: str,
        title: str,
        summary: str,
        details: Dict[str, Any],
    ) -> None:
        payload = {
            "source": "netriq",
            "event_type": event_type,
            "severity": severity,
            "title": title,
            "summary": summary,
            "details": details,
        }
        webhook_url = _validate_webhook_url(os.getenv("NETRIQ_ALERT_WEBHOOK_URL", ""))
        if webhook_url:
            await self.send_webhook_alert(payload)

        if (os.getenv("SMTP_HOST") or "").strip() and (os.getenv("ALERT_EMAIL_TO") or "").strip():
            await asyncio.to_thread(self._send_email_blocking, f"[NetrIQ {severity}] {title}", f"{summary}\n\nDetails: {details}")

    def _send_email_alert(self, payload: Dict[str, Any]):
        """Synchronous SMTP fallback helper."""
        return self._send_email_blocking(
            f"[NetrIQ Alert] {payload.get('title', 'Security Incident')}",
            str(payload),
        )


notification_service = NotificationService()
