"""Protocol-specific security assessment modules (gRPC, WebSocket)."""

from .grpc import probe_grpc_security
from .websocket import probe_websocket_security

__all__ = [
    "probe_grpc_security",
    "probe_websocket_security",
]
