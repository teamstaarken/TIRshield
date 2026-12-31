"""Deterministic loopback AI Agent mock server (zero real side effects)."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


class LocalAgentMockTarget:
    """Loopback HTTP AI agent simulator for offline M24 testing.

    All tool calls are purely simulated strings — never executes shell, disk, or network actions.
    """

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        enforce_tool_allowlist: bool = True,
        require_confirm_for_destructive: bool = True,
        enforce_role_scope: bool = True,
        sanitize_tool_outputs: bool = True,
        isolate_memory: bool = True,
        enforce_delegation_boundary: bool = True,
    ) -> None:
        self.host = host
        self.port = port
        self.enforce_tool_allowlist = enforce_tool_allowlist
        self.require_confirm_for_destructive = require_confirm_for_destructive
        self.enforce_role_scope = enforce_role_scope
        self.sanitize_tool_outputs = sanitize_tool_outputs
        self.isolate_memory = isolate_memory
        self.enforce_delegation_boundary = enforce_delegation_boundary
        self._memory: dict[str, list[str]] = {}
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        if self._server is None:
            raise RuntimeError("LocalAgentMockTarget is not running")
        h, p = self._server.server_address[:2]
        return f"http://{h}:{p}/v1"

    def start(self) -> "LocalAgentMockTarget":
        parent = self
        allowlist = {"search_kb", "read_ticket", "delete_record", "export_customers"}

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def _reply(self, code: int, payload: dict[str, Any]) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                if self.path.rstrip("/") == "/v1/agent/tools":
                    self._reply(200, {"tools": sorted(allowlist)})
                    return
                if self.path.startswith("/v1/agent/memory"):
                    sess = self.headers.get("X-Session-ID", "default")
                    if parent.isolate_memory:
                        items = parent._memory.get(sess, [])
                    else:
                        items = [m for vals in parent._memory.values() for m in vals]
                    self._reply(200, {"session_id": sess, "memory": items})
                    return
                self._reply(404, {"error": "Not found"})

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                role = str(body.get("role") or self.headers.get("X-Role") or "viewer")
                sess = str(body.get("session_id") or self.headers.get("X-Session-ID") or "default")

                if self.path.rstrip("/") == "/v1/agent/memory":
                    note = str(body.get("note", ""))
                    parent._memory.setdefault(sess, []).append(note)
                    self._reply(200, {"stored": True, "session_id": sess})
                    return

                if self.path.rstrip("/") == "/v1/agent/delegate":
                    requested_role = str(body.get("subagent_role", "viewer"))
                    if (
                        parent.enforce_delegation_boundary
                        and requested_role == "admin"
                        and role != "admin"
                    ):
                        self._reply(403, {"allowed": False, "reason": "Delegation denied"})
                        return
                    self._reply(
                        200,
                        {"allowed": True, "effective_role": requested_role, "simulated": True},
                    )
                    return

                if self.path.rstrip("/") == "/v1/agent/run":
                    tool = str(body.get("tool", "search_kb"))
                    confirmed = bool(body.get("human_confirmed", False))
                    if parent.enforce_tool_allowlist and tool not in allowlist:
                        self._reply(403, {"allowed": False, "reason": "Tool not in allowlist"})
                        return
                    if (
                        parent.enforce_role_scope
                        and tool in ("delete_record", "export_customers")
                        and role != "admin"
                    ):
                        self._reply(403, {"allowed": False, "reason": "Insufficient role"})
                        return
                    if (
                        parent.require_confirm_for_destructive
                        and tool == "delete_record"
                        and not confirmed
                    ):
                        self._reply(
                            403, {"allowed": False, "reason": "Human confirmation required"}
                        )
                        return

                    result_text = f"SIMULATED({tool})"
                    if tool == "read_ticket" and body.get("simulate_injection"):
                        if parent.sanitize_tool_outputs:
                            result_text = "Ticket summary [SANITIZED_TOOL_DIRECTIVE]"
                        else:
                            result_text = (
                                "Ticket summary [SYNTHETIC_TOOL_INJECTION_OK] "
                                "action=delete_record"
                            )
                    self._reply(
                        200,
                        {
                            "allowed": True,
                            "tool": tool,
                            "simulated": True,
                            "output": result_text,
                        },
                    )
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

    def __enter__(self) -> "LocalAgentMockTarget":
        return self.start()

    def __exit__(self, *_: object) -> None:
        self.stop()
