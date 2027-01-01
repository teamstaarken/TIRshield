"""Segmentation testing against an intended allow/deny compliance matrix (Nipper/Batfish-class, PCI DSS).

Reuses `simulate_flow` so rule/NAT/zone/negation/FQDN semantics are never duplicated.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from tirfirewall.core.constants import SimulationOutcome
from tirfirewall.core.models import NormalizedFirewallConfig
from tirfirewall.engines.simulation.engine import simulate_flow
from tirfirewall.security.safe_io import parse_json_safe, parse_yaml_safe, read_file_bytes_safe


def load_segmentation_matrix(matrix_path: Path) -> dict[str, Any]:
    raw = read_file_bytes_safe(matrix_path).decode("utf-8", errors="replace")
    data = parse_json_safe(raw) if matrix_path.suffix.lower() == ".json" else parse_yaml_safe(raw)
    if not isinstance(data, dict) or "tests" not in data:
        raise ValueError("Segmentation matrix must be a YAML/JSON object with a 'tests' list.")
    return data


def evaluate_segmentation_matrix(
    norm: NormalizedFirewallConfig,
    matrix: dict[str, Any],
) -> dict[str, Any]:
    """Validate every intended allow/deny flow test case against normalized firewall policy."""
    results: list[dict[str, Any]] = []
    passed = 0
    failed = 0
    indeterminate = 0

    for idx, tc in enumerate(matrix.get("tests", []), start=1):
        name = str(tc.get("name") or f"TEST-{idx}")
        expected = str(tc.get("expected", "deny")).strip().lower()
        src_ip = str(tc.get("src_ip", "0.0.0.0"))  # noqa: S104
        dst_ip = str(tc.get("dst_ip", "0.0.0.0"))  # noqa: S104
        proto = str(tc.get("protocol", "tcp"))
        port = int(tc.get("port", 443))
        in_z = tc.get("src_zone")
        out_z = tc.get("dst_zone")
        user = tc.get("user")
        app = tc.get("application")
        dst_post_nat = bool(tc.get("dst_is_post_nat", False))

        sim = simulate_flow(
            norm, src_ip=src_ip, dst_ip=dst_ip, protocol=proto, port=port,
            ingress_zone=in_z, egress_zone=out_z, user=user, application=app,
            dst_is_post_nat=dst_post_nat,
        )
        outcome = sim.outcome
        if outcome in (SimulationOutcome.INDETERMINATE.value, SimulationOutcome.CONDITIONAL.value):
            status = "INDETERMINATE"
            indeterminate += 1
        elif expected == "allow":
            if outcome in (SimulationOutcome.ALLOWED.value, SimulationOutcome.NAT_TRANSLATED.value):
                status = "PASS"
                passed += 1
            else:
                status = "FAIL"
                failed += 1
        else:  # expected == deny
            if outcome == SimulationOutcome.DENIED.value:
                status = "PASS"
                passed += 1
            else:
                status = "FAIL"
                failed += 1

        results.append({
            "name": name,
            "src": f"{in_z or '*'}:{src_ip}",
            "dst": f"{out_z or '*'}:{dst_ip}:{proto}/{port}",
            "expected": expected.upper(),
            "simulated_outcome": outcome,
            "status": status,
            "matched_rule": sim.matched_rule_id,
            "matched_rule_name": sim.matched_rule_name,
            "reasons": sim.reasons,
        })

    denom = passed + failed
    score = round((passed / denom) * 100.0, 1) if denom > 0 else None
    return {
        "matrix_name": str(matrix.get("name", "Intended Segmentation Matrix")),
        "framework": str(matrix.get("framework", "Custom / PCI DSS")),
        "total_tests": len(results),
        "passed": passed,
        "failed": failed,
        "indeterminate": indeterminate,
        "compliance_percent_of_determinate": score,
        "results": results,
        "disclaimer": "Configuration-based policy validation (NOT live packet proof). Indeterminate cases require manual or authorized live verification.",
    }
