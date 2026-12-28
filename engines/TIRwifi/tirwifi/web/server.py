"""Interactive local Central Web Server UI & Authenticated M25 Sensor Sync API."""

from __future__ import annotations

import json
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .. import __version__
from ..core.ecosystem import TIREcosystemBridge
from ..core.models import Finding, OperatorRole, ReviewerDecision, utc_now_iso
from ..core.rbac import RBACPermissionError, authorize_operator_action, verify_operator_secret
from ..core.secrets import SecretRedactor
from ..core.storage import TIRwifiStorage
from ..modules.m25_multisite_monitoring import MultiSiteMonitoringModule


def _build_dashboard_html(storage: TIRwifiStorage) -> str:
    engs = storage.list_engagements()
    sensors = storage.list_sensors()
    summaries = []
    for e in engs:
        findings = storage.list_findings(e.engagement_id)
        aps = storage.list_access_points(e.engagement_id)
        bts = storage.list_bluetooth_devices(e.engagement_id)
        summaries.append(
            {
                "engagement_id": e.engagement_id,
                "client_name": e.client_name,
                "location": f"{e.location} ({e.site_id})",
                "status": e.status,
                "ap_count": len(aps),
                "bt_count": len(bts),
                "total_findings": len(findings),
                "crit_high": sum(1 for f in findings if f.severity.value in ("Critical", "High")),
            }
        )
    env = Environment(
        loader=FileSystemLoader(str(Path(__file__).resolve().parent.parent / "reporting" / "templates")),
        autoescape=select_autoescape(["html", "j2"]),
    )
    base_html = env.get_template("dashboard.html.j2").render(
        summaries=summaries, generated_at=utc_now_iso()
    )
    sensor_rows = "".join(
        f"<tr><td>{s.sensor_id}</td><td>{s.site_id}</td><td>{s.site_name}</td><td>{s.status}</td><td>{s.last_heartbeat}</td></tr>"
        for s in sensors
    ) or "<tr><td colspan='5'>No remote sensors registered.</td></tr>"
    extra_panel = (
        "<div class='wrap' style='margin-top:16px'>"
        f"<h2>Distributed Multi-Site Sensors ({len(sensors)}) • TIRwifi v{__version__}</h2>"
        "<table><thead><tr><th>Sensor ID</th><th>Site ID</th><th>Site Name</th><th>Status</th><th>Last Heartbeat</th></tr></thead>"
        f"<tbody>{sensor_rows}</tbody></table>"
        "<p style='font-size:12px;color:#475569'>REST APIs: <code>GET /api/v1/health</code>, "
        "<code>GET /api/v1/engagements</code>, <code>GET /api/v1/sensors</code>, "
        "<code>GET /api/v1/findings/&lt;engagement_id&gt;</code>, <code>POST /api/v1/findings/review</code>, "
        "<code>POST /api/v1/sensors/sync</code></p>"
        "</div></body>"
    )
    return base_html.replace("</body>", extra_panel)


def create_dashboard_server(
    storage: TIRwifiStorage | None = None,
    *,
    host: str = "127.0.0.1",
    port: int = 8450,
    require_sensor_auth: bool = False,
) -> ThreadingHTTPServer:
    """Create a local interactive HTTP central dashboard & sensor-sync server."""
    db = storage or TIRwifiStorage()

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            _ = (format, args)

        def _send_json(self, code: int, payload: Any) -> None:
            raw = json.dumps(payload, default=str).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _send_html(self, code: int, body: str) -> None:
            raw = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length <= 0 or length > 5_000_000:
                raise ValueError("Invalid payload length")
            return dict(json.loads(self.rfile.read(length).decode("utf-8")))

        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if path in ("/", "/dashboard"):
                self._send_html(HTTPStatus.OK, _build_dashboard_html(db))
                return
            if path == "/api/v1/health":
                self._send_json(HTTPStatus.OK, {"status": "ok", "version": __version__, **db.verify_integrity()})
                return
            if path == "/api/v1/engagements":
                engs = [SecretRedactor.redact_mapping(e.model_dump(mode="json")) for e in db.list_engagements()]
                self._send_json(HTTPStatus.OK, {"engagements": engs})
                return
            if path == "/api/v1/sensors":
                sensors = [
                    {k: v for k, v in s.model_dump(mode="json").items() if k != "api_token_hash"}
                    for s in db.list_sensors()
                ]
                self._send_json(HTTPStatus.OK, {"sensors": sensors})
                return
            if path.startswith("/api/v1/findings/"):
                eng_id = path.split("/api/v1/findings/", 1)[1].strip("/")
                findings = [SecretRedactor.redact_mapping(f.model_dump(mode="json")) for f in db.list_findings(eng_id)]
                self._send_json(HTTPStatus.OK, {"engagement_id": eng_id, "findings": findings})
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            try:
                body = self._read_json()
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            if path == "/api/v1/findings/review":
                op_user = self.headers.get("X-TIRwifi-Operator") or body.get("operator")
                op_secret = self.headers.get("X-TIRwifi-Token") or body.get("token")
                try:
                    authorize_operator_action(
                        db,
                        action="reviewer_override",
                        username=op_user,
                        secret=op_secret,
                        fallback_role=OperatorRole.REVIEWER,
                        require_registered_operator=True,
                    )
                    dec = ReviewerDecision.model_validate(body)
                    updated = db.apply_reviewer_decision(dec)
                    self._send_json(HTTPStatus.OK, {"status": "updated", "finding": updated.model_dump(mode="json")})
                except RBACPermissionError as exc:
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
                except Exception as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            if path == "/api/v1/sensors/sync":
                sensor_id = str(self.headers.get("X-Sensor-ID") or body.get("sensor_id") or "")
                auth_hdr = self.headers.get("Authorization", "")
                bearer = auth_hdr[7:].strip() if auth_hdr.startswith("Bearer ") else str(body.get("token", ""))
                sensor = db.get_sensor(sensor_id) if sensor_id else None
                if sensor is not None and sensor.api_token_hash:
                    if not verify_operator_secret(bearer, sensor.api_token_hash):
                        self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid sensor authentication token."})
                        return
                elif require_sensor_auth:
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "Registered sensor with API token required."})
                    return

                target_eng = str(body.get("target_engagement_id") or body.get("engagement", {}).get("engagement_id") or "ENG-CENTRAL")
                if db.get_engagement(target_eng) is None:
                    from ..modules.m15_engagement import EngagementManager

                    EngagementManager(db).create_engagement(
                        engagement_id=target_eng,
                        client_name=str(body.get("engagement", {}).get("client_name", "Multi-Site Client")),
                        authorization_confirmed=True,
                    )
                imported: list[Finding] = []
                for rf in body.get("findings", []):
                    item = Finding.model_validate(rf)
                    item.engagement_id = target_eng
                    imported.append(item)
                if imported:
                    db.save_findings(target_eng, imported)
                MultiSiteMonitoringModule(db).register_sensor(
                    sensor_id=sensor_id or "SNS-REMOTE",
                    site_id=str(body.get("site_id") or body.get("engagement", {}).get("site_id") or "SITE-REMOTE"),
                    site_name=str(body.get("site_name") or body.get("engagement", {}).get("location") or "Remote Branch"),
                    status="online",
                )
                self._send_json(HTTPStatus.OK, {"status": "synced", "sensor_id": sensor_id, "imported_findings": len(imported)})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    _ = TIREcosystemBridge  # keeps import surface clear for future export routes
    return ThreadingHTTPServer((host, port), _Handler)


def serve_dashboard(
    storage: TIRwifiStorage | None = None,
    *,
    host: str = "127.0.0.1",
    port: int = 8450,
    stop_event: threading.Event | None = None,
) -> None:
    """Run central dashboard server until interrupted or `stop_event` is set."""
    server = create_dashboard_server(storage, host=host, port=port)
    if stop_event is None:
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
    else:
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        stop_event.wait()
        server.shutdown()
        server.server_close()
        t.join(timeout=2.0)
