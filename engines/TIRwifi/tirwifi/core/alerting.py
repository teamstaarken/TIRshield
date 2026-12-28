"""Real-time outbound alert dispatchers (RFC 5424 Syslog, HTTP/HTTPS Webhook, SMTP Email)."""

from __future__ import annotations

import smtplib
import socket
from email.message import EmailMessage
from typing import Any

import httpx

from .models import AlertRecord, Severity, utc_now_iso
from .secrets import SecretRedactor

_SYSLOG_SEVERITY_MAP = {
    Severity.CRITICAL: 2,  # Critical
    Severity.HIGH: 3,      # Error
    Severity.MEDIUM: 4,    # Warning
    Severity.LOW: 5,       # Notice
    Severity.INFORMATIONAL: 6,  # Informational
}


def format_rfc5424_syslog(alert: AlertRecord, *, hostname: str = "tirwifi-sensor", app_name: str = "TIRwifi") -> str:
    """Format an AlertRecord as a redacted RFC 5424 syslog message."""
    sev_num = _SYSLOG_SEVERITY_MAP.get(alert.severity, 6)
    facility = 10  # security/authorization messages
    pri = facility * 8 + sev_num
    msg_text = SecretRedactor.redact_text(
        f"[{alert.engagement_id}] [{alert.site_id}] [{alert.classification}] "
        f"{alert.alert_type} asset={alert.affected_asset} mac={alert.mac_bssid or 'N/A'} :: {alert.message}"
    )
    ts = alert.created_at or utc_now_iso()
    return f"<{pri}>1 {ts} {hostname} {app_name} - {alert.alert_id} - {msg_text}"


class AlertDispatcher:
    """Sends unsuppressed real-time wireless alerts to SIEM/Syslog, Webhooks, and SMTP."""

    @staticmethod
    def filter_unsuppressed(alerts: list[AlertRecord]) -> list[AlertRecord]:
        return [a for a in alerts if not a.suppressed]

    @classmethod
    def dispatch_syslog(
        cls,
        alerts: list[AlertRecord],
        *,
        host: str,
        port: int = 514,
        use_tcp: bool = False,
        timeout: float = 3.0,
    ) -> int:
        active = cls.filter_unsuppressed(alerts)
        if not active:
            return 0
        sent = 0
        if use_tcp:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                for al in active:
                    line = (format_rfc5424_syslog(al) + "\n").encode("utf-8")
                    sock.sendall(line)
                    sent += 1
        else:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout)
                for al in active:
                    data = format_rfc5424_syslog(al).encode("utf-8")
                    sock.sendto(data, (host, port))
                    sent += 1
        return sent

    @classmethod
    def dispatch_webhook(
        cls,
        alerts: list[AlertRecord],
        *,
        url: str,
        bearer_token: str | None = None,
        timeout: float = 5.0,
        transport: httpx.BaseTransport | None = None,
    ) -> dict[str, Any]:
        active = cls.filter_unsuppressed(alerts)
        if not active:
            return {"sent": 0, "status_code": 204}
        payload = SecretRedactor.redact_mapping(
            {
                "source": "TIRwifi",
                "sent_at": utc_now_iso(),
                "alert_count": len(active),
                "alerts": [a.model_dump(mode="json") for a in active],
            }
        )
        headers = {"Content-Type": "application/json"}
        if bearer_token:
            headers["Authorization"] = f"Bearer {bearer_token}"
        with httpx.Client(timeout=timeout, transport=transport) as client:
            resp = client.post(url, json=payload, headers=headers)
            resp.raise_for_status()
            return {"sent": len(active), "status_code": resp.status_code}

    @classmethod
    def dispatch_smtp(
        cls,
        alerts: list[AlertRecord],
        *,
        smtp_host: str,
        smtp_port: int = 25,
        sender: str = "tirwifi@localhost",
        recipients: list[str] | None = None,
        use_tls: bool = False,
        smtp_client: Any | None = None,
    ) -> int:
        active = cls.filter_unsuppressed(alerts)
        rcpts = [r for r in (recipients or []) if r.strip()]
        if not active or not rcpts:
            return 0
        lines = [
            f"- [{a.severity.value}] ({a.site_id}) {a.alert_type} | {a.affected_asset}: "
            f"{SecretRedactor.redact_text(a.message)}"
            for a in active
        ]
        msg = EmailMessage()
        msg["Subject"] = f"[TIRwifi Alert] {len(active)} Wireless Security Event(s)"
        msg["From"] = sender
        msg["To"] = ", ".join(rcpts)
        msg.set_content("Real-time TIRwifi wireless security alert summary:\n\n" + "\n".join(lines))

        if smtp_client is not None:
            smtp_client.send_message(msg)
            return len(active)

        with smtplib.SMTP(smtp_host, smtp_port, timeout=5.0) as server:
            if use_tls:
                server.starttls()
            server.send_message(msg)
        return len(active)

    @classmethod
    def dispatch(cls, alerts: list[AlertRecord], config: dict[str, Any]) -> dict[str, Any]:
        """Dispatch unsuppressed alerts across configured channels (`syslog`, `webhook`, `smtp`)."""
        summary: dict[str, Any] = {"syslog_sent": 0, "webhook_sent": 0, "smtp_sent": 0}
        if cfg_sys := config.get("syslog"):
            summary["syslog_sent"] = cls.dispatch_syslog(
                alerts,
                host=str(cfg_sys["host"]),
                port=int(cfg_sys.get("port", 514)),
                use_tcp=bool(cfg_sys.get("use_tcp", False)),
            )
        if cfg_wh := config.get("webhook"):
            res = cls.dispatch_webhook(
                alerts,
                url=str(cfg_wh["url"]),
                bearer_token=cfg_wh.get("bearer_token"),
                transport=cfg_wh.get("transport"),
            )
            summary["webhook_sent"] = res["sent"]
        if cfg_smtp := config.get("smtp"):
            summary["smtp_sent"] = cls.dispatch_smtp(
                alerts,
                smtp_host=str(cfg_smtp["host"]),
                smtp_port=int(cfg_smtp.get("port", 25)),
                sender=str(cfg_smtp.get("sender", "tirwifi@localhost")),
                recipients=list(cfg_smtp.get("recipients", [])),
                use_tls=bool(cfg_smtp.get("use_tls", False)),
                smtp_client=cfg_smtp.get("smtp_client"),
            )
        return summary
