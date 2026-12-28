"""Opt-in read-only LDAP anonymous-bind probe (zero credential guessing or writes)."""

from __future__ import annotations

import socket
from typing import Any

# Minimal BER-encoded LDAP v3 anonymous BindRequest (messageID=1, version=3, empty DN, empty simple auth)
_ANON_BIND_REQ = b"\x30\x0c\x02\x01\x01\x60\x07\x02\x01\x03\x04\x00\x80\x00"


def check_ldap_anonymous_bind(
    host: str,
    port: int = 389,
    *,
    opt_in: bool = False,
    timeout: float = 4.0,
) -> dict[str, Any]:
    """Send a single read-only LDAPv3 anonymous BindRequest when explicitly opted in."""
    if not opt_in:
        return {"host": host, "port": port, "status": "skipped", "reason": "opt_in=False (offline default)"}
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(_ANON_BIND_REQ)
            resp = sock.recv(256)
        # LDAP BindResponse resultCode=success appears as \x0a\x01\x00 inside tag 0x61
        allowed = (b"\x61" in resp) and (b"\x0a\x01\x00" in resp)
        return {
            "host": host,
            "port": port,
            "status": "completed",
            "anonymous_bind_allowed": allowed,
        }
    except OSError as exc:
        return {"host": host, "port": port, "status": "unreachable", "reason": str(exc)}
