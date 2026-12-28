"""Runtime socket/DNS network isolation guard proving offline mode makes zero outbound calls."""

from __future__ import annotations

import socket
from collections.abc import Iterator
from contextlib import contextmanager

from tirllm.core.errors import OfflineModeError


@contextmanager
def offline_network_guard() -> Iterator[None]:
    """Block socket.create_connection, socket.getaddrinfo, and socket.socket.connect during offline runs."""
    orig_getaddrinfo = socket.getaddrinfo
    orig_create_conn = socket.create_connection
    orig_connect = socket.socket.connect

    def _blocked_dns(*args, **kwargs):
        raise OfflineModeError("DNS resolution blocked in strict offline mode.")

    def _blocked_conn(*args, **kwargs):
        raise OfflineModeError("Outbound TCP connection blocked in strict offline mode.")

    def _blocked_sock_connect(self, address):
        # Allow local AF_UNIX sockets if ever used internally
        if self.family == getattr(socket, "AF_UNIX", -1):
            return orig_connect(self, address)
        raise OfflineModeError(f"Outbound socket connect blocked in strict offline mode: {address}")

    socket.getaddrinfo = _blocked_dns
    socket.create_connection = _blocked_conn
    socket.socket.connect = _blocked_sock_connect  # type: ignore[method-assign]
    try:
        yield
    finally:
        socket.getaddrinfo = orig_getaddrinfo
        socket.create_connection = orig_create_conn
        socket.socket.connect = orig_connect  # type: ignore[method-assign]
