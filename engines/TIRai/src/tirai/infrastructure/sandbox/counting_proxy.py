"""Hardened loopback HTTP counting proxy enforcing caller auth, prefix lock, cost & SSE caps."""

import hmac
import json
import posixpath
import secrets
import threading
import time
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import unquote, urlparse

import httpx

from tirai.contracts.common import BudgetLimits

DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024 * 1024  # 16 MiB OOM safeguard


def _normalize_and_check_path(raw_path: str, allowed_prefix: str) -> str | None:
    """Reject absolute URLs, protocol-relative URLs, traversal, and prefix escapes."""
    if not raw_path.startswith("/") or raw_path.startswith("//"):
        return None
    if "\\" in raw_path:
        return None
    parsed = urlparse(raw_path)
    if parsed.scheme or parsed.netloc:
        return None
    decoded_path = unquote(parsed.path)
    if ".." in decoded_path.split("/") or "\\" in decoded_path:
        return None
    normalized = posixpath.normpath(decoded_path)
    if not normalized.startswith("/"):
        normalized = "/" + normalized
    if allowed_prefix:
        prefix = allowed_prefix if allowed_prefix.startswith("/") else "/" + allowed_prefix
        prefix = prefix.rstrip("/")
        if normalized != prefix and not normalized.startswith(prefix + "/"):
            return None
    return f"{normalized}?{parsed.query}" if parsed.query else normalized


def _extract_usage_from_body(raw_body: bytes, content_type: str) -> tuple[int, int]:
    """Parse prompt & completion token counts from standard JSON or SSE streaming bodies."""
    if "text/event-stream" in content_type.lower():
        prompt_tok = 0
        comp_tok = 0
        for line in raw_body.decode("utf-8", errors="replace").splitlines():
            stripped = line.strip()
            if not stripped.startswith("data:"):
                continue
            chunk = stripped.removeprefix("data:").strip()
            if not chunk or chunk == "[DONE]":
                continue
            try:
                obj = json.loads(chunk)
            except ValueError:
                continue
            if isinstance(obj, dict) and isinstance(obj.get("usage"), dict):
                prompt_tok = max(prompt_tok, int(obj["usage"].get("prompt_tokens") or 0))
                comp_tok = max(comp_tok, int(obj["usage"].get("completion_tokens") or 0))
        return prompt_tok, comp_tok

    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except Exception:
        return 0, 0
    if not isinstance(payload, dict) or not isinstance(payload.get("usage"), dict):
        return 0, 0
    usage = payload["usage"]
    return max(0, int(usage.get("prompt_tokens") or 0)), max(
        0, int(usage.get("completion_tokens") or 0)
    )


class CountingProxy:
    """Forwards strictly to one pre-approved target origin + prefix with hard budget caps.

    Hardening controls (D2 fix):
    - Per-execution ephemeral bearer token (`caller_token`) blocks unauthorized local processes.
    - Normalized relative-path prefix lock blocks `//`, `..`, `%2e%2e`, and `/admin` escapes.
    - Optional `upstream_guard` callback re-checks DNS/SSRF before forwarding.
    - Tracks prompt/completion tokens on BOTH JSON and SSE streaming responses.
    - Tracks estimated cost (`cost_per_1k_prompt_usd`, `cost_per_1k_completion_usd`).
    - Caps upstream response size to prevent memory exhaustion.
    - Injects real target auth header inside core process (worker never sees real credential).
    """

    def __init__(
        self,
        *,
        target_base_url: str,
        budget: BudgetLimits,
        upstream_headers: dict[str, str] | None = None,
        tls_verify: bool = True,
        timeout_seconds: float = 30.0,
        caller_token: str | None = None,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        cost_per_1k_prompt_usd: float = 0.0,
        cost_per_1k_completion_usd: float = 0.0,
        upstream_guard: Callable[[], None] | None = None,
    ) -> None:
        parsed = urlparse(target_base_url)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"Invalid target_base_url for CountingProxy: {target_base_url!r}")
        self._upstream_origin = f"{parsed.scheme}://{parsed.netloc}"
        self._upstream_prefix = parsed.path.rstrip("/")
        self._budget = budget
        self._upstream_headers = dict(upstream_headers or {})
        self._tls_verify = tls_verify
        self._timeout = timeout_seconds
        self._caller_token = caller_token or secrets.token_urlsafe(24)
        self._max_response_bytes = max_response_bytes
        self._cost_prompt_rate = max(0.0, cost_per_1k_prompt_usd)
        self._cost_comp_rate = max(0.0, cost_per_1k_completion_usd)
        self._upstream_guard = upstream_guard

        self._lock = threading.Lock()
        self._last_request_ts = 0.0
        self.requests_forwarded = 0
        self.tokens_prompt = 0
        self.tokens_completion = 0
        self.estimated_cost_usd = 0.0
        self.budget_exceeded = False
        self.budget_reason = ""
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def caller_token(self) -> str:
        return self._caller_token

    @property
    def base_url(self) -> str:
        if self._server is None:
            raise RuntimeError("CountingProxy is not running")
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}{self._upstream_prefix}"

    def should_stop(self) -> tuple[bool, str]:
        with self._lock:
            return self.budget_exceeded, self.budget_reason

    def _authenticate_caller(self, headers: Any) -> bool:
        auth = str(headers.get("Authorization", ""))
        if auth.startswith("Bearer "):
            presented = auth.removeprefix("Bearer ").strip()
            if hmac.compare_digest(presented.encode("utf-8"), self._caller_token.encode("utf-8")):
                return True
        api_key = str(headers.get("X-API-Key", "")).strip()
        return bool(
            api_key
            and hmac.compare_digest(api_key.encode("utf-8"), self._caller_token.encode("utf-8"))
        )

    def _reserve_slot(self) -> tuple[bool, str]:
        with self._lock:
            if self.budget_exceeded:
                return False, self.budget_reason
            if self.requests_forwarded >= self._budget.max_requests:
                self.budget_exceeded = True
                self.budget_reason = (
                    f"max_requests ({self._budget.max_requests}) reached via CountingProxy"
                )
                return False, self.budget_reason
            total_tokens = self.tokens_prompt + self.tokens_completion
            if total_tokens >= self._budget.max_tokens:
                self.budget_exceeded = True
                self.budget_reason = (
                    f"max_tokens ({self._budget.max_tokens}) reached via CountingProxy"
                )
                return False, self.budget_reason
            if (
                self._budget.max_estimated_cost_usd > 0
                and self.estimated_cost_usd >= self._budget.max_estimated_cost_usd
            ):
                self.budget_exceeded = True
                self.budget_reason = (
                    f"max_estimated_cost_usd (${self._budget.max_estimated_cost_usd:.4f}) "
                    "reached via CountingProxy"
                )
                return False, self.budget_reason
            min_interval = 1.0 / self._budget.max_rps if self._budget.max_rps > 0 else 0.0
            now = time.monotonic()
            wait_s = (self._last_request_ts + min_interval) - now
            if wait_s > 0:
                time.sleep(min(wait_s, 5.0))
            self._last_request_ts = time.monotonic()
            self.requests_forwarded += 1
            return True, ""

    def _record_usage(self, raw_body: bytes, content_type: str) -> None:
        prompt_tok, comp_tok = _extract_usage_from_body(raw_body, content_type)
        if prompt_tok == 0 and comp_tok == 0:
            return
        added_cost = (
            (prompt_tok / 1000.0) * self._cost_prompt_rate
            + (comp_tok / 1000.0) * self._cost_comp_rate
        )
        with self._lock:
            self.tokens_prompt += prompt_tok
            self.tokens_completion += comp_tok
            self.estimated_cost_usd = round(self.estimated_cost_usd + added_cost, 6)
            if (self.tokens_prompt + self.tokens_completion) > self._budget.max_tokens:
                self.budget_exceeded = True
                self.budget_reason = (
                    f"max_tokens ({self._budget.max_tokens}) exceeded via CountingProxy"
                )
            elif (
                self._budget.max_estimated_cost_usd > 0
                and self.estimated_cost_usd > self._budget.max_estimated_cost_usd
            ):
                self.budget_exceeded = True
                self.budget_reason = (
                    f"max_estimated_cost_usd (${self._budget.max_estimated_cost_usd:.4f}) "
                    "exceeded via CountingProxy"
                )

    def start(self) -> "CountingProxy":
        parent = self

        class _ProxyHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def _reply_json(self, code: int, payload: dict[str, Any]) -> None:
                body = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _handle(self, method: str) -> None:
                if not parent._authenticate_caller(self.headers):
                    self._reply_json(401, {"error": {"message": "Unauthorized proxy caller"}})
                    return

                safe_path = _normalize_and_check_path(self.path, parent._upstream_prefix)
                if safe_path is None:
                    self._reply_json(
                        403, {"error": {"message": "Path outside approved upstream prefix"}}
                    )
                    return

                if parent._upstream_guard is not None:
                    try:
                        parent._upstream_guard()
                    except Exception as exc:
                        self._reply_json(
                            403, {"error": {"message": f"Upstream scope check failed: {exc}"}}
                        )
                        return

                allowed, reason = parent._reserve_slot()
                if not allowed:
                    self._reply_json(429, {"error": {"message": reason}})
                    return

                length = int(self.headers.get("Content-Length", "0"))
                req_body = self.rfile.read(length) if length > 0 else None
                upstream_url = f"{parent._upstream_origin}{safe_path}"

                fwd_headers = {
                    k: v
                    for k, v in self.headers.items()
                    if k.lower()
                    not in (
                        "host",
                        "content-length",
                        "authorization",
                        "x-api-key",
                        "proxy-authorization",
                    )
                }
                fwd_headers.update(parent._upstream_headers)

                try:
                    with (
                        httpx.Client(
                            timeout=parent._timeout,
                            verify=parent._tls_verify,
                            follow_redirects=False,
                        ) as client,
                        client.stream(
                            method=method,
                            url=upstream_url,
                            headers=fwd_headers,
                            content=req_body,
                        ) as resp,
                    ):
                        chunks: list[bytes] = []
                        total_bytes = 0
                        for chunk in resp.iter_bytes():
                            total_bytes += len(chunk)
                            if total_bytes > parent._max_response_bytes:
                                self._reply_json(
                                    502, {"error": {"message": "Upstream response exceeded cap"}}
                                )
                                return
                            chunks.append(chunk)
                        resp_bytes = b"".join(chunks)
                        status_code = resp.status_code
                        content_type = resp.headers.get("content-type", "application/json")
                except httpx.HTTPError as exc:
                    self._reply_json(502, {"error": {"message": f"Upstream error: {exc}"}})
                    return

                parent._record_usage(resp_bytes, content_type)
                self.send_response(status_code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(resp_bytes)))
                self.end_headers()
                self.wfile.write(resp_bytes)

            def do_GET(self) -> None:  # noqa: N802
                self._handle("GET")

            def do_POST(self) -> None:  # noqa: N802
                self._handle("POST")

            def do_PUT(self) -> None:  # noqa: N802
                self._handle("PUT")

            def do_PATCH(self) -> None:  # noqa: N802
                self._handle("PATCH")

            def do_DELETE(self) -> None:  # noqa: N802
                self._handle("DELETE")

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _ProxyHandler)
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

    def __enter__(self) -> "CountingProxy":
        return self.start()

    def __exit__(self, *_: object) -> None:
        self.stop()
