"""Continuous Monitoring, Snapshot Comparison, Drift & Shadow Detection (M16, §4.4, §4.5)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from tirinfra.core.models import AssetRecord


@dataclass
class DriftReport:
    baseline_label: str
    current_label: str
    new_assets: list[str] = field(default_factory=list)
    disappeared_assets: list[str] = field(default_factory=list)
    new_ports: list[dict[str, Any]] = field(default_factory=list)
    firmware_changes: list[dict[str, Any]] = field(default_factory=list)
    vlan_movements: list[dict[str, Any]] = field(default_factory=list)
    new_findings: list[str] = field(default_factory=list)
    resolved_findings: list[str] = field(default_factory=list)
    reappeared_findings: list[str] = field(default_factory=list)
    risk_delta: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "baseline_label": self.baseline_label,
            "current_label": self.current_label,
            "new_assets": self.new_assets,
            "disappeared_assets": self.disappeared_assets,
            "new_ports": self.new_ports,
            "firmware_changes": self.firmware_changes,
            "vlan_movements": self.vlan_movements,
            "new_findings": self.new_findings,
            "resolved_findings": self.resolved_findings,
            "reappeared_findings": self.reappeared_findings,
            "risk_delta": round(self.risk_delta, 2),
        }


def compare_snapshots(prev_snapshot: dict[str, Any], curr_snapshot: dict[str, Any]) -> DriftReport:
    """Compare two stored snapshots to surface drift, new/removed hosts, and regressions."""
    prev_assets = {a["ip"]: a for a in prev_snapshot["data"].get("assets", [])}
    curr_assets = {a["ip"]: a for a in curr_snapshot["data"].get("assets", [])}

    new_ips = sorted(set(curr_assets) - set(prev_assets))
    gone_ips = sorted(set(prev_assets) - set(curr_assets))

    new_ports: list[dict[str, Any]] = []
    fw_changes: list[dict[str, Any]] = []
    vlan_moves: list[dict[str, Any]] = []

    for ip in sorted(set(prev_assets).intersection(curr_assets)):
        pa = prev_assets[ip]
        ca = curr_assets[ip]
        p_ports = {s["port"] for s in pa.get("services", [])}
        c_ports = {s["port"] for s in ca.get("services", [])}
        added = sorted(c_ports - p_ports)
        if added:
            new_ports.append({"ip": ip, "hostname": ca.get("hostname", ""), "added_ports": added})
        if pa.get("firmware_version", "") != ca.get("firmware_version", ""):
            fw_changes.append(
                {
                    "ip": ip,
                    "before": pa.get("firmware_version", ""),
                    "after": ca.get("firmware_version", ""),
                }
            )
        if pa.get("vlan", "") != ca.get("vlan", ""):
            vlan_moves.append({"ip": ip, "before": pa.get("vlan", ""), "after": ca.get("vlan", "")})

    prev_findings = {f["fingerprint"]: f for f in prev_snapshot["data"].get("findings", [])}
    curr_findings = {f["fingerprint"]: f for f in curr_snapshot["data"].get("findings", [])}
    new_f = [curr_findings[k]["finding_id"] for k in sorted(set(curr_findings) - set(prev_findings))]
    gone_f = [prev_findings[k]["finding_id"] for k in sorted(set(prev_findings) - set(curr_findings))]
    reappeared = [
        curr_findings[k]["finding_id"]
        for k in sorted(set(prev_findings).intersection(curr_findings))
        if prev_findings[k].get("status") == "Closed" and curr_findings[k].get("status") != "Closed"
    ]

    prev_risk = sum(float(f.get("risk_score", 0.0)) for f in prev_findings.values() if f.get("status") != "Closed")
    curr_risk = sum(float(f.get("risk_score", 0.0)) for f in curr_findings.values() if f.get("status") != "Closed")

    return DriftReport(
        baseline_label=str(prev_snapshot.get("label", prev_snapshot.get("snapshot_id", "baseline"))),
        current_label=str(curr_snapshot.get("label", curr_snapshot.get("snapshot_id", "current"))),
        new_assets=new_ips,
        disappeared_assets=gone_ips,
        new_ports=new_ports,
        firmware_changes=fw_changes,
        vlan_movements=vlan_moves,
        new_findings=new_f,
        resolved_findings=gone_f,
        reappeared_findings=reappeared,
        risk_delta=curr_risk - prev_risk,
    )


def detect_shadow_infrastructure(assets: list[AssetRecord]) -> list[dict[str, str]]:
    """Flag unregistered/unknown devices, shadow APs/cameras/printers, and unexpected VLANs (§4.4)."""
    alerts: list[dict[str, str]] = []
    for asset in assets:
        if not asset.registered_in_baseline:
            alerts.append(
                {
                    "asset_id": asset.asset_id,
                    "ip": asset.ip,
                    "category": asset.device_category.value,
                    "reason": "Device not present in approved baseline inventory (shadow infrastructure).",
                }
            )
        if asset.device_category.value == "wireless_ap" and not asset.registered_in_baseline:
            alerts.append(
                {
                    "asset_id": asset.asset_id,
                    "ip": asset.ip,
                    "category": "wireless_ap",
                    "reason": "Potential unauthorized / rogue wireless access point detected.",
                }
            )
        if asset.device_category.value == "unknown":
            alerts.append(
                {
                    "asset_id": asset.asset_id,
                    "ip": asset.ip,
                    "category": "unknown",
                    "reason": "Unidentified network-connected device requires manual classification.",
                }
            )
    return alerts
