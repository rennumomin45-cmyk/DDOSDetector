"""Alert severity policy, precautions, and optional notification hooks.

Mitigation advice is advisory only. Nothing in this module blocks traffic.
"""
from __future__ import annotations

import logging
import smtplib
from email.message import EmailMessage

from app.core import config

logger = logging.getLogger(__name__)

PRECAUTIONS: dict[str, list[str]] = {
    "SYN Flood": [
        "Enable SYN cookies on the server or load balancer.",
        "Rate-limit new connections per source IP at the edge.",
        "Tune the SYN backlog and shorten half-open connection timeouts.",
        "Ask the upstream provider about SYN-flood scrubbing if volume persists.",
    ],
    "UDP Flood": [
        "Filter UDP traffic to ports that are not required by the service.",
        "Rate-limit UDP packets per source at the edge firewall.",
        "Disable or restrict UDP services that can be abused for amplification.",
        "Engage upstream scrubbing if link saturation continues.",
    ],
    "ICMP Flood": [
        "Limit ICMP echo request rate at the edge.",
        "Block or deprioritize inbound ICMP during the incident window.",
        "Protect network devices with control-plane rate limiting.",
    ],
    "HTTP Flood": [
        "Enable WAF rate limiting per IP and per session.",
        "Serve cached content and shield origin servers behind a CDN.",
        "Challenge suspicious clients with CAPTCHA or proof-of-work checks.",
        "Tighten request timeouts and connection limits on the web tier.",
    ],
}


def severity_for(predicted_class: str, confidence: float, streak: int, consecutive_n: int) -> str | None:
    """Return HIGH/MEDIUM/LOW for an attack prediction, else None."""
    if predicted_class not in PRECAUTIONS:
        return None
    if confidence < 0.6:
        return "LOW"
    if streak >= consecutive_n:
        return "HIGH"
    return "MEDIUM"


def precautions_for(attack_type: str) -> list[str]:
    return list(PRECAUTIONS.get(attack_type, []))


def notify(alert: dict) -> None:
    """Optional webhook/email hook, off unless configured in .env."""
    if config.ALERT_WEBHOOK_URL:
        try:
            import httpx

            httpx.post(config.ALERT_WEBHOOK_URL, json=alert, timeout=5.0)
        except Exception as exc:  # notification failure must never break detection
            logger.warning("Alert webhook failed: %s", exc)
    if config.ALERT_EMAIL_TO and config.SMTP_HOST:
        try:
            msg = EmailMessage()
            msg["Subject"] = f"[THREAT-PULSE] {alert.get('severity')} alert: {alert.get('attack_type')}"
            msg["From"] = config.SMTP_FROM or config.SMTP_USER or "threat-pulse@localhost"
            msg["To"] = config.ALERT_EMAIL_TO
            msg.set_content(
                f"Attack: {alert.get('attack_type')}\n"
                f"Severity: {alert.get('severity')}\n"
                f"Confidence: {alert.get('confidence')}\n"
                f"Packets/sec: {alert.get('pps')}\n"
                "Open the THREAT-PULSE console for details and recommended precautions."
            )
            with smtplib.SMTP(config.SMTP_HOST, config.SMTP_PORT, timeout=10) as smtp:
                smtp.starttls()
                if config.SMTP_USER:
                    smtp.login(config.SMTP_USER, config.SMTP_PASSWORD)
                smtp.send_message(msg)
        except Exception as exc:
            logger.warning("Alert email failed: %s", exc)
