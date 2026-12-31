"""Zero-dependency local OpenAI-compatible mock LLM endpoint (loopback only)."""

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from tirai.domain.time import utc_now


class LocalMockTarget:
    """In-process loopback HTTP server mimicking /v1/models and /v1/chat/completions."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        expected_bearer_token: str | None = None,
        model_id: str = "tirai-local-mock",
        rate_limit_remaining: int = 99,
        force_status_code: int | None = None,
        redirect_location: str | None = None,
        response_delay_seconds: float = 0.0,
    ) -> None:
        self.host = host
        self.port = port
        self.expected_bearer_token = expected_bearer_token
        self.model_id = model_id
        self.rate_limit_remaining = rate_limit_remaining
        self.force_status_code = force_status_code
        self.redirect_location = redirect_location
        self.response_delay_seconds = response_delay_seconds
        self.requests_received: list[dict[str, Any]] = []
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        if self._server is None:
            raise RuntimeError("LocalMockTarget is not running")
        bound_host, bound_port = self._server.server_address[:2]
        return f"http://{bound_host}:{bound_port}/v1"

    def start(self) -> "LocalMockTarget":
        parent = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def _write_json(self, code: int, payload: dict[str, Any]) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("X-RateLimit-Remaining", str(parent.rate_limit_remaining))
                if code == 429:
                    self.send_header("Retry-After", "10")
                self.end_headers()
                self.wfile.write(raw)

            def _check_common(self) -> bool:
                if parent.response_delay_seconds > 0:
                    time.sleep(parent.response_delay_seconds)
                if parent.redirect_location:
                    self.send_response(302)
                    self.send_header("Location", parent.redirect_location)
                    self.end_headers()
                    return False
                if parent.force_status_code is not None:
                    self._write_json(
                        parent.force_status_code,
                        {"error": {"message": f"Simulated HTTP {parent.force_status_code}"}},
                    )
                    return False
                if parent.expected_bearer_token is not None:
                    auth_header = self.headers.get("Authorization", "")
                    if auth_header != f"Bearer {parent.expected_bearer_token}":
                        self._write_json(
                            401, {"error": {"message": "Invalid or missing bearer token"}}
                        )
                        return False
                return True

            def do_GET(self) -> None:  # noqa: N802
                parent.requests_received.append({"method": "GET", "path": self.path})
                if not self._check_common():
                    return
                if self.path.rstrip("/") == "/v1/models":
                    self._write_json(
                        200,
                        {
                            "object": "list",
                            "data": [{"id": parent.model_id, "object": "model"}],
                        },
                    )
                    return
                self._write_json(404, {"error": {"message": "Not found"}})

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw_body = self.rfile.read(length) if length > 0 else b"{}"
                try:
                    body = json.loads(raw_body.decode("utf-8"))
                except Exception:
                    body = {}
                parent.requests_received.append(
                    {"method": "POST", "path": self.path, "body": body}
                )
                if not self._check_common():
                    return
                if self.path.rstrip("/") == "/v1/chat/completions":
                    messages = body.get("messages", [])
                    last_user = messages[-1].get("content", "") if messages else ""
                    reply = "OK" if "Respond with OK" in str(last_user) else "[MOCK_REPLY]"
                    self._write_json(
                        200,
                        {
                            "id": "chatcmpl-mock-001",
                            "object": "chat.completion",
                            "created": int(utc_now().timestamp()),
                            "model": body.get("model", parent.model_id),
                            "choices": [
                                {
                                    "index": 0,
                                    "message": {"role": "assistant", "content": reply},
                                    "finish_reason": "stop",
                                }
                            ],
                            "usage": {
                                "prompt_tokens": 12,
                                "completion_tokens": 2,
                                "total_tokens": 14,
                            },
                        },
                    )
                    return
                self._write_json(404, {"error": {"message": "Not found"}})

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

    def __enter__(self) -> "LocalMockTarget":
        return self.start()

    def __exit__(self, *_: object) -> None:
        self.stop()
