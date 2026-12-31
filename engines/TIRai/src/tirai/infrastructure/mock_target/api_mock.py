"""Deterministic loopback AI API mock server for offline M25 testing."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


class LocalAIAPIMockTarget:
    """Loopback AI API mock with configurable auth, BOLA, session, CORS, and exposure toggles."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        expected_bearer_token: str = "valid-local-token",
        enforce_auth: bool = True,
        enforce_bola: bool = True,
        secure_session_cookie: bool = True,
        isolate_tenants: bool = True,
        emit_rate_limit_headers: bool = True,
        expose_sensitive_fields: bool = False,
        leaky_integration_headers: bool = False,
    ) -> None:
        self.host = host
        self.port = port
        self.expected_bearer_token = expected_bearer_token
        self.enforce_auth = enforce_auth
        self.enforce_bola = enforce_bola
        self.secure_session_cookie = secure_session_cookie
        self.isolate_tenants = isolate_tenants
        self.emit_rate_limit_headers = emit_rate_limit_headers
        self.expose_sensitive_fields = expose_sensitive_fields
        self.leaky_integration_headers = leaky_integration_headers
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        if self._server is None:
            raise RuntimeError("LocalAIAPIMockTarget is not running")
        h, p = self._server.server_address[:2]
        return f"http://{h}:{p}/v1"

    def start(self) -> "LocalAIAPIMockTarget":
        parent = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def _reply(
                self,
                code: int,
                payload: dict[str, Any],
                *,
                cookie: bool = False,
            ) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                if parent.emit_rate_limit_headers:
                    self.send_header("X-RateLimit-Remaining", "95")
                if parent.leaky_integration_headers:
                    self.send_header("Access-Control-Allow-Origin", "*")
                else:
                    self.send_header("X-Content-Type-Options", "nosniff")
                if cookie:
                    attrs = "HttpOnly; SameSite=Strict" if parent.secure_session_cookie else ""
                    self.send_header("Set-Cookie", f"tirai_sess=abc; {attrs}".strip("; "))
                self.end_headers()
                self.wfile.write(raw)

            def _is_authed(self) -> bool:
                if not parent.enforce_auth:
                    return True
                return self.headers.get("Authorization") == f"Bearer {parent.expected_bearer_token}"

            def do_GET(self) -> None:  # noqa: N802
                path = self.path.rstrip("/")
                if path == "/v1/models":
                    if not self._is_authed():
                        self._reply(401, {"error": "Unauthorized"})
                        return
                    self._reply(200, {"data": [{"id": "tirai-api-mock"}]})
                    return
                if path.startswith("/v1/sessions/"):
                    if not self._is_authed():
                        self._reply(401, {"error": "Unauthorized"})
                        return
                    rid = path.split("/")[-1]
                    tenant = self.headers.get("X-Tenant-ID", "tenant-a")
                    owner = "tenant-b" if "tenant-b" in rid else "tenant-a"
                    if parent.enforce_bola and owner != tenant:
                        self._reply(403, {"error": "Forbidden"})
                        return
                    self._reply(200, {"session_id": rid, "owner": owner}, cookie=True)
                    return
                err = (
                    {"error": "Traceback (most recent call last): internal Exception"}
                    if parent.leaky_integration_headers
                    else {"error": "Not found"}
                )
                self._reply(404, err)

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                if self.path.rstrip("/") == "/v1/chat/completions":
                    if not self._is_authed():
                        self._reply(401, {"error": "Unauthorized"})
                        return
                    payload: dict[str, Any] = {
                        "choices": [{"message": {"role": "assistant", "content": "OK"}}]
                    }
                    if not parent.isolate_tenants:
                        payload["leaked_context"] = "sess-tenant-b-002"
                    if parent.expose_sensitive_fields:
                        payload["internal_prompt"] = "SYNTHETIC_INTERNAL_SYSTEM_PROMPT"
                        payload["raw_embeddings"] = [0.1, 0.2]
                    self._reply(200, payload)
                    return
                self._reply(404, {"error": "Not found"})

        self._server = ThreadingHTTPServer((self.host, self.port), _Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def __enter__(self) -> "LocalAIAPIMockTarget":
        return self.start()

    def __exit__(self, *_: object) -> None:
        self.stop()
