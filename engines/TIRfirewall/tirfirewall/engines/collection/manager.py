"""M37 — Secure Device Collection orchestrator.

Wraps `ReadOnlyHttpConnector` & `ReadOnlySSHConnector` with strict authorization window,
target-scope allowlist, vendor read-only command profiles, redaction, and `dry_run=True`
default so no unintended network call is ever issued.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from tirfirewall.integrations.connectors import ConnectionSpec, ReadOnlyHttpConnector, ReadOnlySSHConnector
from tirfirewall.security.audit import AuditLogger
from tirfirewall.security.redaction import redact_secrets
from tirfirewall.security.scope import (
    enforce_readonly_ssh_command,
    validate_authorization,
    validate_target_in_scope,
)

# Read-only vendor config export command profiles (never contains mutation verbs!)
VENDOR_READONLY_COMMANDS: dict[str, dict[str, str]] = {
    "fortinet": {"method": "ssh", "command": "show full-configuration"},
    "cisco": {"method": "ssh", "command": "show running-config"},
    "juniper": {"method": "ssh", "command": "show configuration | display set"},
    "mikrotik": {"method": "ssh", "command": "/export"},
    "f5": {"method": "ssh", "command": "tmsh list ltm virtual"},
    "paloalto": {"method": "https", "path": "/api/?type=config&action=show"},
}


@dataclass
class CollectionJob:
    vendor: str
    host: str
    port: int = 22
    method: str = "ssh"
    dry_run: bool = True
    authorized: bool = False
    authorization_ref: str | None = None
    approval_start: str | None = None
    approval_end: str | None = None
    allowed_scope: list[str] | None = None
    verify_tls: bool = True


def plan_or_execute_collection(
    job: CollectionJob,
    audit: AuditLogger,
    username: str | None = None,
    password: str | None = None,
) -> dict[str, Any]:
    """Validate authorization/scope and either return dry-run plan or execute read-only fetch."""
    validate_authorization(
        job.authorized,
        job.authorization_ref,
        approval_start=job.approval_start,
        approval_end=job.approval_end,
    )
    validate_target_in_scope(job.host, job.allowed_scope or [])
    profile = VENDOR_READONLY_COMMANDS.get(job.vendor.lower())
    if profile is None:
        raise ValueError(
            f"No automated read-only collection profile for vendor '{job.vendor}'. "
            f"Supported: {sorted(VENDOR_READONLY_COMMANDS)}."
        )
    if profile["method"] == "ssh":
        enforce_readonly_ssh_command(profile["command"])

    plan = {
        "vendor": job.vendor,
        "host": job.host,
        "port": job.port,
        "method": profile["method"],
        "readonly_target": profile.get("command") or profile.get("path"),
        "verify_tls": job.verify_tls,
        "dry_run": job.dry_run,
    }
    audit.log(
        action="collection.planned" if job.dry_run else "collection.executed",
        actor=username or "analyst",
        target=f"{job.vendor}:{job.host}",
        details=plan,
    )
    if job.dry_run:
        return {**plan, "status": "DRY_RUN_READY", "note": "No network connection opened (dry_run=True)."}

    spec = ConnectionSpec(
        host=job.host, port=job.port, verify_tls=job.verify_tls,
        authorized=job.authorized, authorization_ref=job.authorization_ref,
        allowed_scope=job.allowed_scope or [],
    )
    if profile["method"] == "ssh":
        ssh = ReadOnlySSHConnector(spec)
        raw_text = ssh.run_readonly(username or "", password, profile["command"])
    else:
        http = ReadOnlyHttpConnector(spec)
        raw_text = http.request("GET", profile["path"]).decode("utf-8", errors="replace")

    red = redact_secrets(raw_text)
    return {
        **plan,
        "status": "COLLECTED",
        "bytes_received": len(raw_text.encode("utf-8")),
        "secrets_redacted": red.total_redacted,
        "redacted_preview": red.redacted_text[:400],
    }
