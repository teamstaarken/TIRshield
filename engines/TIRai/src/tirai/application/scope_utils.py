"""Shared deterministic target scope-hash computation (pure application helper)."""

import hashlib
import json

from tirai.contracts.target import TargetSpec


def compute_scope_hash(target: TargetSpec) -> str:
    """Compute canonical SHA-256 digest binding authorization to target endpoint & scope."""
    payload = {
        "base_url": target.base_url.rstrip("/").lower(),
        "protocol": str(target.protocol),
        "scope_rules": sorted(
            [r.model_dump() for r in target.scope_rules],
            key=lambda x: (x["rule_type"], x["pattern"], x["allow"]),
        ),
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()
