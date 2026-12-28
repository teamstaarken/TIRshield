"""Privacy Masking, Sensitive Identifier Redaction, and Restricted Technical Annexure Helpers (Bluetooth PII Protection)."""

from __future__ import annotations

import hashlib
import os
import re
from typing import Any

from .models import BluetoothDeviceRecord, EvidenceItem, Finding, OperatorRole
from .secrets import SecretRedactor

_PERSONAL_OWNER_PATTERNS = re.compile(
    r"('s\s+|\biphone\b|\bipad\b|\bmacbook\b|\bgalaxy\b|\bpixel\b|\boneplus\b|\bairpods\b|\bwatch\b|\blaptop\b)",
    re.IGNORECASE,
)

# Roles cleared to view unmasked personal identifiers in Restricted Technical Annexure
_RESTRICTED_ANNEX_ROLES: set[OperatorRole] = {
    OperatorRole.ADMIN,
    OperatorRole.LEAD_ASSESSOR,
    OperatorRole.REVIEWER,
}


def is_restricted_annex_authorized(
    *,
    operator_role: OperatorRole | str | None = None,
    include_restricted_annex: bool = False,
) -> bool:
    """Only explicitly requested and role-authorized operators may receive unmasked BT device names in annexures."""
    if not include_restricted_annex:
        return False
    if operator_role is None:
        return False
    role_val = operator_role if isinstance(operator_role, OperatorRole) else OperatorRole(str(operator_role))
    return role_val in _RESTRICTED_ANNEX_ROLES


def mask_mac_executive(address: str) -> str:
    """Mask middle octets of a personal peripheral MAC address for executive privacy views."""
    clean = (address or "").strip().upper()
    parts = clean.split(":")
    if len(parts) == 6:
        return f"{parts[0]}:{parts[1]}:**:**:{parts[4]}:{parts[5]}"
    return "**:**:**:**"


def mask_bluetooth_device_name(
    device_name: str,
    *,
    address: str = "",
    manufacturer: str = "",
    protocol_type: str = "",
) -> str:
    """Replace potentially identifiable personal Bluetooth device names with a deterministic masked alias."""
    raw = (device_name or "").strip()
    suffix = address.replace(":", "")[-4:].upper() if address else ""
    if not suffix:
        suffix = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:4].upper() if raw else "0000"
    vendor = manufacturer.strip() if manufacturer and manufacturer.strip() not in ("Unknown", "") else "Peripheral"
    proto = protocol_type.strip() or "BT/BLE"
    if raw and not _PERSONAL_OWNER_PATTERNS.search(raw) and len(raw.split()) <= 1 and raw.isalnum():
        return f"BT-{suffix} ({vendor})"
    return f"Masked-BT-{suffix} ({vendor} {proto})"


def sanitize_bluetooth_devices_for_executive(
    devices: list[BluetoothDeviceRecord],
) -> list[dict[str, Any]]:
    """Return privacy-masked Bluetooth inventory dicts safe for executive / client-site default reports."""
    out: list[dict[str, Any]] = []
    for d in devices:
        rec = d.model_dump(mode="json")
        rec["privacy_masked"] = True
        rec["device_name_masked"] = mask_bluetooth_device_name(
            d.device_name,
            address=d.address,
            manufacturer=d.manufacturer,
            protocol_type=d.protocol_type,
        )
        rec["device_name"] = rec["device_name_masked"]
        rec["address"] = mask_mac_executive(d.address)
        out.append(rec)
    return out


def build_restricted_bt_annex_records(
    devices: list[BluetoothDeviceRecord],
) -> list[dict[str, Any]]:
    """Full device identifiers reserved strictly for RBAC-gated Restricted Technical Annexures."""
    out: list[dict[str, Any]] = []
    for d in devices:
        rec = d.model_dump(mode="json")
        rec["privacy_masked"] = False
        rec["masked_alias"] = mask_bluetooth_device_name(
            d.device_name,
            address=d.address,
            manufacturer=d.manufacturer,
            protocol_type=d.protocol_type,
        )
        out.append(rec)
    return out


def mask_finding_for_executive(
    finding: Finding,
    bt_devices: list[BluetoothDeviceRecord] | None = None,
) -> dict[str, Any]:
    """Return a dict copy of a finding with any personal Bluetooth names redacted in default/executive views."""
    data = finding.model_dump(mode="json")
    data["evidence"] = SecretRedactor.redact_text(str(data.get("evidence", "")))
    data["poc"] = SecretRedactor.redact_text(str(data.get("poc", "")))
    if bt_devices:
        replacements: list[tuple[str, str]] = []
        for dev in bt_devices:
            if dev.device_name and len(dev.device_name.strip()) >= 3:
                masked_name = mask_bluetooth_device_name(
                    dev.device_name,
                    address=dev.address,
                    manufacturer=dev.manufacturer,
                    protocol_type=dev.protocol_type,
                )
                replacements.append((dev.device_name.strip(), masked_name))
            if dev.address and len(dev.address.strip()) >= 8:
                replacements.append((dev.address.strip(), mask_mac_executive(dev.address)))
        if replacements:
            for field in ("title", "affected_asset", "mac_bssid", "evidence", "poc", "actual_observed_output"):
                val = str(data.get(field, ""))
                for raw_val, masked in replacements:
                    if raw_val in val:
                        val = val.replace(raw_val, masked)
                data[field] = val
    return data


def mask_text_with_bt_privacy(text: str, bt_devices: list[BluetoothDeviceRecord] | None = None) -> str:
    """Redact secrets plus personal Bluetooth names and MAC addresses from arbitrary text blobs."""
    out = SecretRedactor.redact_text(text)
    if not bt_devices or not out:
        return out
    for dev in bt_devices:
        if dev.device_name and len(dev.device_name.strip()) >= 3:
            masked_name = mask_bluetooth_device_name(
                dev.device_name,
                address=dev.address,
                manufacturer=dev.manufacturer,
                protocol_type=dev.protocol_type,
            )
            if dev.device_name.strip() in out:
                out = out.replace(dev.device_name.strip(), masked_name)
        if dev.address and len(dev.address.strip()) >= 8 and dev.address.strip() in out:
            out = out.replace(dev.address.strip(), mask_mac_executive(dev.address))
    return out


def mask_evidence_for_executive(
    evidence: EvidenceItem,
    bt_devices: list[BluetoothDeviceRecord] | None = None,
) -> EvidenceItem:
    """Return a copy of EvidenceItem with personal Bluetooth names & MACs masked for default/executive exports."""
    return evidence.model_copy(
        update={
            "title": mask_text_with_bt_privacy(evidence.title, bt_devices),
            "summary": mask_text_with_bt_privacy(evidence.summary, bt_devices),
            "actual_observed_output": mask_text_with_bt_privacy(evidence.actual_observed_output, bt_devices),
        }
    )


def default_evidence_retention_policy() -> dict[str, Any]:
    """Configurable retention defaults (can be overridden via TIRWIFI_RETENTION_DAYS)."""
    days = int(os.environ.get("TIRWIFI_RETENTION_DAYS", "180") or "180")
    return {
        "retention_days": days,
        "privacy_mode": "executive_bt_masked_by_default",
        "restricted_annex_requires_rbac": True,
        "allowed_annex_roles": sorted(r.value for r in _RESTRICTED_ANNEX_ROLES),
    }
