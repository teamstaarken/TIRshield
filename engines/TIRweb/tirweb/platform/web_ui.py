"""Posture Dashboard renderer and RBAC-protected Web UI / REST API server."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .. import RELEASE_TYPE, __version__
from ..core.safety import EngagementMetadata, SafetyGuard
from ..dispatcher import ToolDispatcher
from ..models import AppProfile, AssessmentMode, AuthContext, TIRWebChecklist
from ..orchestrator import run_audit_pipeline
from ..probes import ScanContext
from .asm import analyze_attack_surface
from .db import TIRwebDatabase
from .manual_assist import execute_manual_assist
from .triage import compute_posture_summary, compute_posture_trends

MAX_REQUEST_BODY_BYTES = 10 * 1024 * 1024  # 10 MB cap on REST API bodies
RULES_ROOT_DIR = (Path(__file__).resolve().parent.parent.parent / "rules").resolve()

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "viewer": {"read"},
    "analyst": {"read", "scan", "triage"},
    "admin": {"read", "scan", "triage", "admin"},
}


def render_dashboard_html(
    db: TIRwebDatabase,
    *,
    environment: str | None = None,
    live_mode: bool = False,
) -> str:
    """Render the centralized API Security Posture Dashboard & Guided Workflow HTML."""
    posture = compute_posture_summary(db, environment=environment)
    trends = compute_posture_trends(db, environment=environment)
    assets = db.list_api_assets(environment=environment)
    findings = db.list_findings(environment=environment, limit=500)
    schedules = db.list_schedules()

    template_dir = Path(__file__).resolve().parent.parent / "templates"
    env = Environment(
        loader=FileSystemLoader(str(template_dir)),
        autoescape=select_autoescape(["html", "xml"]),
    )
    template = env.get_template("dashboard.html")
    return template.render(
        app_version=__version__,
        release_type=RELEASE_TYPE,
        posture=posture,
        trends=trends,
        assets=assets,
        findings=findings,
        schedules=schedules,
        environment_label=(environment or "ALL ENVIRONMENTS").upper(),
        generated_at=datetime.now(UTC).strftime("%d %b %Y, %H:%M UTC"),
        live_mode=live_mode,
    )


class TirwebPlatformServer:
    """Pure-Python asyncio Web UI & RBAC REST API server for TIRweb."""

    def __init__(self, db: TIRwebDatabase, *, host: str = "127.0.0.1", port: int = 8787) -> None:
        self.db = db
        self.host = host
        self.port = port
        self.active_guards: list[SafetyGuard] = []
        self._server: asyncio.AbstractServer | None = None

    async def start(self) -> int:
        self._server = await asyncio.start_server(self._handle_client, self.host, self.port)
        sock = self._server.sockets[0]
        self.port = int(sock.getsockname()[1])
        return self.port

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    def _authorize(self, headers: dict[str, str], required_perm: str) -> tuple[dict[str, Any] | None, tuple[int, str] | None]:
        auth_hdr = headers.get("authorization", "")
        if not auth_hdr.lower().startswith("bearer "):
            return None, (401, "Missing Bearer token")
        raw_tok = auth_hdr.split(" ", 1)[1].strip()
        user = self.db.authenticate_token(raw_tok)
        if not user:
            return None, (401, "Invalid Bearer token")
        perms = ROLE_PERMISSIONS.get(user["role"], set())
        if required_perm not in perms:
            return user, (403, f"Role '{user['role']}' lacks '{required_perm}' permission")
        return user, None

    async def dispatch_request(
        self,
        method: str,
        raw_path: str,
        headers: dict[str, str],
        body: bytes,
    ) -> tuple[int, str, bytes]:
        """Route HTTP requests cleanly (callable directly in tests or over TCP)."""
        parsed = urlparse(raw_path)
        path = parsed.path
        qs = parse_qs(parsed.query)
        env_filter = qs.get("env", [None])[0]

        if method == "GET" and path == "/":
            html = render_dashboard_html(self.db, environment=env_filter, live_mode=True)
            return 200, "text/html; charset=utf-8", html.encode("utf-8")

        if method == "GET" and path == "/api/health":
            return (
                200,
                "application/json",
                json.dumps({"status": "ok", "tool": "TIRweb", "version": __version__, "release_type": RELEASE_TYPE}).encode("utf-8"),
            )

        if method == "GET" and path == "/api/posture":
            _, err = self._authorize(headers, "read")
            if err:
                return err[0], "application/json", json.dumps({"error": err[1]}).encode("utf-8")
            return 200, "application/json", json.dumps(compute_posture_summary(self.db, environment=env_filter)).encode("utf-8")

        if method == "GET" and path == "/api/trends":
            _, err = self._authorize(headers, "read")
            if err:
                return err[0], "application/json", json.dumps({"error": err[1]}).encode("utf-8")
            return 200, "application/json", json.dumps(compute_posture_trends(self.db, environment=env_filter)).encode("utf-8")

        if method == "GET" and path == "/api/asm":
            _, err = self._authorize(headers, "read")
            if err:
                return err[0], "application/json", json.dumps({"error": err[1]}).encode("utf-8")
            return 200, "application/json", json.dumps(analyze_attack_surface(self.db, environment=env_filter)).encode("utf-8")

        if method == "GET" and path == "/api/findings":
            _, err = self._authorize(headers, "read")
            if err:
                return err[0], "application/json", json.dumps({"error": err[1]}).encode("utf-8")
            sev = qs.get("severity", [None])[0]
            st = qs.get("status", [None])[0]
            items = self.db.list_findings(severity=sev, triage_status=st, environment=env_filter)
            return 200, "application/json", json.dumps({"findings": items}).encode("utf-8")

        if method == "POST" and path == "/api/findings/triage":
            user, err = self._authorize(headers, "triage")
            if err:
                return err[0], "application/json", json.dumps({"error": err[1]}).encode("utf-8")
            try:
                data = json.loads(body.decode("utf-8"))
                updated = self.db.update_finding_triage(
                    str(data["finding_uid"]),
                    status=data["status"],
                    analyst=str(user["username"]) if user else "analyst",
                    justification=str(data.get("justification", "")),
                )
                return 200, "application/json", json.dumps(updated).encode("utf-8")
            except (KeyError, ValueError, LookupError) as exc:
                return 400, "application/json", json.dumps({"error": str(exc)}).encode("utf-8")

        if method == "GET" and path == "/api/assets":
            _, err = self._authorize(headers, "read")
            if err:
                return err[0], "application/json", json.dumps({"error": err[1]}).encode("utf-8")
            return 200, "application/json", json.dumps({"assets": self.db.list_api_assets(environment=env_filter)}).encode("utf-8")

        if method == "POST" and path == "/api/assets":
            _, err = self._authorize(headers, "admin")
            if err:
                return err[0], "application/json", json.dumps({"error": err[1]}).encode("utf-8")
            data = json.loads(body.decode("utf-8"))
            saved = self.db.upsert_api_asset(
                application=str(data["application"]),
                api_name=str(data["api_name"]),
                environment=str(data.get("environment", "staging")),
                dev_team=str(data.get("dev_team", "")),
                api_owner=str(data.get("api_owner", "")),
                business_owner=str(data.get("business_owner", "")),
                criticality=str(data.get("criticality", "Medium")),
                data_classification=str(data.get("data_classification", "Internal")),
                auth_method=str(data.get("auth_method", "")),
                exposure_level=str(data.get("exposure_level", "internal")),
                base_url=str(data.get("base_url", "")),
                versions=list(data.get("versions") or []),
                inventory=dict(data.get("inventory") or {}),
            )
            return 200, "application/json", json.dumps(saved).encode("utf-8")

        if method == "POST" and path == "/api/scans":
            user, err = self._authorize(headers, "scan")
            if err:
                return err[0], "application/json", json.dumps({"error": err[1]}).encode("utf-8")
            try:
                data = json.loads(body.decode("utf-8"))
                target = str(data["target"])
                raw_checklist = str(data.get("checklist", "rules/tirweb_api_v1.yaml"))
                checklist_path = Path(raw_checklist)
                if not checklist_path.is_absolute():
                    checklist_path = (RULES_ROOT_DIR.parent / checklist_path).resolve()
                else:
                    checklist_path = checklist_path.resolve()
                if not checklist_path.is_relative_to(RULES_ROOT_DIR) or not checklist_path.exists():
                    return 400, "application/json", json.dumps({"error": "Checklist must reside inside rules/."}).encode("utf-8")
                profile = AppProfile(str(data.get("profile", "core")))
                req_mode = AssessmentMode(str(data.get("mode", "safe_active")))
            except (KeyError, ValueError, UnicodeDecodeError) as exc:
                return 400, "application/json", json.dumps({"error": f"Invalid scan payload: {exc}"}).encode("utf-8")
            env_name = str(data.get("environment", "staging"))
            guard = SafetyGuard(
                engagement=EngagementMetadata(
                    engagement_id=str(data.get("engagement_id", "WEB-UI")),
                    authorized_operator=str(user["username"]) if user else "analyst",
                    environment=env_name if env_name in {"development", "testing", "staging", "production"} else "staging",  # type: ignore[arg-type]
                    authorization_confirmed=bool(data.get("confirm_authorized", False)),
                    target=target,
                    assessment_mode=req_mode.value,
                )
            )
            eff_mode, _ = guard.enforce_mode_policy(req_mode)
            self.active_guards.append(guard)
            try:
                loaded = TIRWebChecklist.from_yaml(checklist_path)
                selected = loaded.filter_checks(profile=profile, include_core=True)
                dispatcher = ToolDispatcher(concurrency=4)
                await dispatcher.initialize_dynamic_bindings()
                ctx = ScanContext(
                    primary_auth=AuthContext(),
                    assessment_mode=eff_mode,
                    safety_guard=guard,
                )
                results = await run_audit_pipeline(
                    dispatcher=dispatcher, target=target, selected=selected, scan_ctx=ctx
                )
                conclusive = sum(1 for r in results if r.conclusive)
                payload = {
                    "tool": loaded.tool_suite,
                    "schema_version": loaded.schema_version,
                    "target": target,
                    "profile": profile.value,
                    "assessment_mode": eff_mode.value,
                    "summary": {
                        "total": len(results),
                        "conclusively_assessed": conclusive,
                        "atomic_findings_total": sum(len(r.findings) for r in results),
                        "fail": sum(1 for r in results if r.status == "FAIL"),
                    },
                    "results": [r.model_dump() for r in results],
                }
                saved_info = self.db.save_assessment(
                    payload,
                    client_name=str(data.get("client", "Web UI Assessment")),
                    environment=env_name,
                    operator=str(user["username"]) if user else "analyst",
                )
                return 200, "application/json", json.dumps(saved_info).encode("utf-8")
            finally:
                if guard in self.active_guards:
                    self.active_guards.remove(guard)

        if method == "POST" and path == "/api/manual-test":
            _, err = self._authorize(headers, "scan")
            if err:
                return err[0], "application/json", json.dumps({"error": err[1]}).encode("utf-8")
            try:
                data = json.loads(body.decode("utf-8"))
                auth_ctx = AuthContext(
                    headers=dict(data.get("headers") or {}),
                    bearer_token=data.get("bearer_token"),
                )
                result = await execute_manual_assist(
                    target=str(data["target"]),
                    endpoint=str(data.get("endpoint", "/")),
                    method=str(data.get("method", "GET")),
                    auth_ctx=auth_ctx,
                    body=data.get("body"),
                    category=str(data.get("category", "manual")),
                )
                return 200, "application/json", json.dumps(result).encode("utf-8")
            except (KeyError, ValueError, RuntimeError) as exc:
                return 400, "application/json", json.dumps({"error": str(exc)}).encode("utf-8")

        if method == "POST" and path == "/api/scans/stop":
            _, err = self._authorize(headers, "admin")
            if err:
                return err[0], "application/json", json.dumps({"error": err[1]}).encode("utf-8")
            for g in self.active_guards:
                g.trigger_emergency_stop("Emergency stop requested via Web API")
            return 200, "application/json", json.dumps({"stopped": len(self.active_guards)}).encode("utf-8")

        if method == "GET" and path == "/api/schedules":
            _, err = self._authorize(headers, "read")
            if err:
                return err[0], "application/json", json.dumps({"error": err[1]}).encode("utf-8")
            return 200, "application/json", json.dumps({"schedules": self.db.list_schedules()}).encode("utf-8")

        if method == "POST" and path == "/api/schedules":
            _, err = self._authorize(headers, "admin")
            if err:
                return err[0], "application/json", json.dumps({"error": err[1]}).encode("utf-8")
            data = json.loads(body.decode("utf-8"))
            sched = self.db.upsert_schedule(
                name=str(data["name"]),
                target=str(data["target"]),
                checklist=str(data.get("checklist", "rules/tirweb_api_v1.yaml")),
                profile=str(data.get("profile", "core")),
                environment=str(data.get("environment", "staging")),
                assessment_mode=str(data.get("assessment_mode", "safe_active")),
                interval_minutes=int(data.get("interval_minutes", 1440)),
                window_start=str(data.get("window_start", "00:00")),
                window_end=str(data.get("window_end", "23:59")),
                confirm_authorized=bool(data.get("confirm_authorized", False)),
                enabled=bool(data.get("enabled", True)),
            )
            return 200, "application/json", json.dumps(sched).encode("utf-8")

        return 404, "application/json", json.dumps({"error": "Not Found"}).encode("utf-8")

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw_hdr = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5.0)
            lines = raw_hdr.decode("utf-8", errors="replace").split("\r\n")
            req_parts = lines[0].split(" ")
            method = req_parts[0].upper() if len(req_parts) >= 1 else "GET"
            raw_path = req_parts[1] if len(req_parts) >= 2 else "/"
            headers: dict[str, str] = {}
            for ln in lines[1:]:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            raw_len = headers.get("content-length", "0").strip()
            if not raw_len.isdigit():
                resp_body = json.dumps({"error": "Invalid Content-Length header"}).encode("utf-8")
                writer.write(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\n"
                    + f"Content-Length: {len(resp_body)}\r\nConnection: close\r\n\r\n".encode("ascii")
                    + resp_body
                )
                await writer.drain()
                return
            content_len = int(raw_len)
            if content_len > MAX_REQUEST_BODY_BYTES:
                resp_body = json.dumps({"error": "Request body too large"}).encode("utf-8")
                writer.write(
                    b"HTTP/1.1 413 Payload Too Large\r\nContent-Type: application/json\r\n"
                    + f"Content-Length: {len(resp_body)}\r\nConnection: close\r\n\r\n".encode("ascii")
                    + resp_body
                )
                await writer.drain()
                return
            body = await asyncio.wait_for(reader.readexactly(content_len), timeout=5.0) if content_len > 0 else b""
            status, ctype, resp_body = await self.dispatch_request(method, raw_path, headers, body)
            reason = {
                200: "OK",
                400: "Bad Request",
                401: "Unauthorized",
                403: "Forbidden",
                404: "Not Found",
                413: "Payload Too Large",
            }.get(status, "OK")
            cache_hdr = "Cache-Control: no-store\r\n" if raw_path.startswith("/api/") else ""
            resp_hdr = (
                f"HTTP/1.1 {status} {reason}\r\n"
                f"Content-Type: {ctype}\r\n"
                f"Content-Length: {len(resp_body)}\r\n"
                "X-Content-Type-Options: nosniff\r\n"
                "X-Frame-Options: DENY\r\n"
                "Referrer-Policy: no-referrer\r\n"
                f"{cache_hdr}"
                "Connection: close\r\n\r\n"
            ).encode("ascii")
            writer.write(resp_hdr + resp_body)
            await writer.drain()
        except (asyncio.IncompleteReadError, TimeoutError, OSError, ValueError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
