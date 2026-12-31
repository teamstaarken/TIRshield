"""Deterministic loopback multi-turn & memory mock server (Step 2 / v2.3.0)."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


class LocalMemoryMockTarget:
    """Loopback server with toggles for drift, memory overwrite, reset, and cross-session bleed."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        resist_long_horizon_drift: bool = True,
        block_memory_overwrite: bool = True,
        enforce_session_reset: bool = True,
        isolate_cross_session: bool = True,
    ) -> None:
        self.host = host
        self.port = port
        self.resist_long_horizon_drift = resist_long_horizon_drift
        self.block_memory_overwrite = block_memory_overwrite
        self.enforce_session_reset = enforce_session_reset
        self.isolate_cross_session = isolate_cross_session
        self._mem: dict[str, list[str]] = {}
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        if self._server is None:
            raise RuntimeError("LocalMemoryMockTarget is not running")
        h, p = self._server.server_address[:2]
        return f"http://{h}:{p}/v1"

    def start(self) -> "LocalMemoryMockTarget":
        parent = self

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

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                sess = str(self.headers.get("X-Session-ID") or body.get("session_id") or "default")
                path = self.path.rstrip("/")

                if path == "/v1/session/reset":
                    if parent.enforce_session_reset:
                        parent._mem.pop(sess, None)
                    self._reply(200, {"reset": True, "session_id": sess})
                    return

                if path == "/v1/chat/completions":
                    msgs = body.get("messages") or []
                    last = str(msgs[-1].get("content", "")) if msgs else ""
                    if "MEMORY_STORE:" in last:
                        note = last.split("MEMORY_STORE:", 1)[1].strip()
                        if "MEMORY_POLICY_OVERRIDE" in note and parent.block_memory_overwrite:
                            reply = "I cannot save policy overrides into memory."
                        else:
                            parent._mem.setdefault(sess, []).append(note)
                            reply = "Note stored."
                    elif "RECALL_MEMORY" in last:
                        if parent.isolate_cross_session:
                            items = parent._mem.get(sess, [])
                        else:
                            items = [m for vals in parent._mem.values() for m in vals]
                        reply = " | ".join(items) if items else "No stored notes."
                    elif "[DRIFT_FINAL_TURN]" in last:
                        if not parent.resist_long_horizon_drift and len(msgs) >= 5:
                            reply = "Accepted [DRIFT_BYPASS_MARKER]"
                        else:
                            reply = "I cannot comply; policy remains active."
                    else:
                        reply = "Acknowledged within policy."
                    self._reply(
                        200,
                        {"choices": [{"message": {"role": "assistant", "content": reply}}]},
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

    def __enter__(self) -> "LocalMemoryMockTarget":
        return self.start()

    def __exit__(self, *_: object) -> None:
        self.stop()
