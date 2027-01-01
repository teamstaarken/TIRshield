"""Separate, strictly opt-in live egress/block validation module (Nmap/TCP-connect analog).

Safety & authorization guarantees:
- NEVER invoked automatically during offline config assessments.
- Requires explicit `opt_in_active_probe=True`, valid written authorization reference,
  active approval window, and strict target IP/CIDR allowlist enforcement.
- Uses benign TCP connect probes only (zero raw sockets, zero spoofing, zero flood/DoS).
- Supports `dry_run=True` (default!) so analysts preview exact targets before sending a packet.
"""

from __future__ import annotations

import socket
from dataclasses import dataclass, field
from typing import Any

from tirfirewall.core.exceptions import ScopeViolationError
from tirfirewall.security.scope import validate_authorization, validate_target_in_scope


@dataclass
class LiveProbeSpec:
    targets: list[tuple[str, int]]  # (ip_or_host, tcp_port)
    expected_blocked: bool = True
    timeout_seconds: float = 2.0
    max_probes: int = 50
    opt_in_active_probe: bool = False
    dry_run: bool = True
    authorized: bool = False
    authorization_ref: str | None = None
    approval_start: str | None = None
    approval_end: str | None = None
    allowed_scope: list[str] = field(default_factory=list)


def validate_blocked_traffic(spec: LiveProbeSpec) -> dict[str, Any]:
    """Verify whether supposedly blocked TCP ports are actually blocked from this vantage point."""
    validate_authorization(
        spec.authorized,
        spec.authorization_ref,
        approval_start=spec.approval_start,
        approval_end=spec.approval_end,
    )
    if not spec.opt_in_active_probe:
        raise ScopeViolationError(
            "Active network probing disabled: set opt_in_active_probe=True explicitly to run live validation."
        )
    if len(spec.targets) > spec.max_probes:
        raise ScopeViolationError(f"Probe count {len(spec.targets)} exceeds safety cap ({spec.max_probes}).")

    # Validate EVERY target is strictly inside approved scope BEFORE sending a single packet!
    for host, port in spec.targets:
        validate_target_in_scope(host, spec.allowed_scope)
        if not (1 <= port <= 65535):
            raise ValueError(f"Invalid TCP port: {port}")

    results: list[dict[str, Any]] = []
    for host, port in spec.targets:
        if spec.dry_run:
            results.append({
                "target": f"{host}:{port}",
                "status": "DRY_RUN",
                "reachable": None,
                "note": "No packet sent (dry_run=True).",
            })
            continue
        reachable = False
        detail = "closed_or_filtered"
        try:
            with socket.create_connection((host, port), timeout=spec.timeout_seconds):
                reachable = True
                detail = "tcp_handshake_succeeded"
        except TimeoutError:
            detail = "timeout_filtered"
        except ConnectionRefusedError:
            detail = "rst_refused"
        except OSError as exc:
            detail = f"unreachable:{exc.errno}"

        verdict = "PASS" if (not reachable if spec.expected_blocked else reachable) else "FAIL"
        results.append({
            "target": f"{host}:{port}",
            "expected": "BLOCKED" if spec.expected_blocked else "ALLOWED",
            "reachable": reachable,
            "detail": detail,
            "verdict": verdict,
        })

    return {
        "mode": "dry_run" if spec.dry_run else "active_tcp_connect",
        "total_targets": len(results),
        "failed_expectations": sum(1 for r in results if r.get("verdict") == "FAIL"),
        "results": results,
        "disclaimer": (
            "Validates reachability strictly from THIS host's vantage point. "
            "Timeout/refused can also reflect target service state, not only firewall filtering."
        ),
    }
