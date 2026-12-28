"""M12: Wireless Network Mapping & Visualization (topology JSON + inline SVG diagrams)."""

from __future__ import annotations

import html
import time
from collections import Counter, defaultdict
from typing import Any

from ..core.models import (
    AccessPointRecord,
    BluetoothDeviceRecord,
    DetectionMethod,
    EngagementRecord,
    ModuleExecutionResult,
    RogueClassification,
    SpatialSurveyPoint,
)
from .base import BaseWirelessModule


def _render_channel_svg(channel_counts: dict[str, int]) -> str:
    if not channel_counts:
        return '<svg xmlns="http://www.w3.org/2000/svg" width="520" height="70"><text x="16" y="38" fill="#64748b" font-family="Segoe UI, Arial" font-size="12">No channel observations available.</text></svg>'
    items = sorted(channel_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:12]
    max_val = max(v for _, v in items) or 1
    bar_h = 22
    height = 36 + len(items) * (bar_h + 8)
    rows: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="560" height="{height}" viewBox="0 0 560 {height}">',
        '<rect width="560" height="100%" fill="#f8fafc" rx="8"/>',
        '<text x="14" y="22" font-family="Segoe UI, Arial" font-size="12" font-weight="700" fill="#0f172a">Channel &amp; Band Distribution (AP Radio Count)</text>',
    ]
    for idx, (label, cnt) in enumerate(items):
        y = 34 + idx * (bar_h + 8)
        w = int((cnt / max_val) * 320)
        rows.append(
            f'<text x="14" y="{y + 15}" font-family="Segoe UI, Arial" font-size="11" fill="#334155">{html.escape(label)}</text>'
        )
        rows.append(f'<rect x="165" y="{y + 2}" width="{max(12, w)}" height="16" rx="4" fill="#0284c7"/>')
        rows.append(
            f'<text x="{172 + max(12, w)}" y="{y + 14}" font-family="Segoe UI, Arial" font-size="11" font-weight="600" fill="#0f172a">{cnt}</text>'
        )
    rows.append("</svg>")
    return "\n".join(rows)


def _render_topology_svg(aps: list[AccessPointRecord], bt_count: int) -> str:
    corp = sum(1 for a in aps if a.network_role == "corporate" and a.rogue_classification == RogueClassification.APPROVED)
    guest = sum(1 for a in aps if a.network_role == "guest")
    rogues = sum(1 for a in aps if a.rogue_classification in (RogueClassification.CONFIRMED_ROGUE, RogueClassification.SUSPICIOUS))
    neighbors = sum(1 for a in aps if a.rogue_classification == RogueClassification.NEIGHBOR_UNKNOWN)
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="640" height="155" viewBox="0 0 640 155">
  <rect width="640" height="155" fill="#f8fafc" rx="8"/>
  <text x="16" y="24" font-family="Segoe UI, Arial" font-size="12" font-weight="700" fill="#0f172a">Wireless Environment Segmentation &amp; Asset Classification Map</text>
  <rect x="16" y="42" width="140" height="88" rx="8" fill="#dbeafe" stroke="#1e40af"/>
  <text x="86" y="66" text-anchor="middle" font-family="Segoe UI, Arial" font-size="11" font-weight="700" fill="#1e3a8a">Corporate Approved</text>
  <text x="86" y="96" text-anchor="middle" font-family="Segoe UI, Arial" font-size="22" font-weight="700" fill="#1e3a8a">{corp}</text>
  <text x="86" y="116" text-anchor="middle" font-family="Segoe UI, Arial" font-size="10" fill="#334155">AP Radios</text>

  <rect x="172" y="42" width="140" height="88" rx="8" fill="#dcfce7" stroke="#166534"/>
  <text x="242" y="66" text-anchor="middle" font-family="Segoe UI, Arial" font-size="11" font-weight="700" fill="#166534">Guest / Visitor</text>
  <text x="242" y="96" text-anchor="middle" font-family="Segoe UI, Arial" font-size="22" font-weight="700" fill="#166534">{guest}</text>
  <text x="242" y="116" text-anchor="middle" font-family="Segoe UI, Arial" font-size="10" fill="#334155">AP Radios</text>

  <rect x="328" y="42" width="140" height="88" rx="8" fill="#fee2e2" stroke="#991b1b"/>
  <text x="398" y="66" text-anchor="middle" font-family="Segoe UI, Arial" font-size="11" font-weight="700" fill="#991b1b">Rogue / Suspicious</text>
  <text x="398" y="96" text-anchor="middle" font-family="Segoe UI, Arial" font-size="22" font-weight="700" fill="#991b1b">{rogues}</text>
  <text x="398" y="116" text-anchor="middle" font-family="Segoe UI, Arial" font-size="10" fill="#334155">AP Alerts</text>

  <rect x="484" y="42" width="140" height="88" rx="8" fill="#f1f5f9" stroke="#475569"/>
  <text x="554" y="66" text-anchor="middle" font-family="Segoe UI, Arial" font-size="11" font-weight="700" fill="#334155">Neighbor / BT-BLE</text>
  <text x="554" y="96" text-anchor="middle" font-family="Segoe UI, Arial" font-size="22" font-weight="700" fill="#334155">{neighbors} / {bt_count}</text>
  <text x="554" y="116" text-anchor="middle" font-family="Segoe UI, Arial" font-size="10" fill="#475569">External AP / BT</text>
</svg>"""


def _rssi_color(rssi_dbm: int) -> str:
    if rssi_dbm >= -55:
        return "#16a34a"  # strong green
    if rssi_dbm >= -67:
        return "#eab308"  # moderate yellow
    if rssi_dbm >= -75:
        return "#f97316"  # fair orange
    return "#dc2626"      # weak / dead-zone red


def _render_spatial_heatmap_svg(points: list[SpatialSurveyPoint]) -> str:
    if not points:
        return ""
    max_x = max((p.x for p in points), default=10.0) or 10.0
    max_y = max((p.y for p in points), default=10.0) or 10.0
    min_x = min((p.x for p in points), default=0.0)
    min_y = min((p.y for p in points), default=0.0)
    span_x = max(1.0, max_x - min_x)
    span_y = max(1.0, max_y - min_y)
    w, h, pad = 560, 220, 32

    circles: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}">',
        f'<rect width="{w}" height="{h}" fill="#f8fafc" stroke="#cbd5e1" rx="8"/>',
        '<text x="14" y="20" font-family="Segoe UI, Arial" font-size="12" font-weight="700" fill="#0f172a">Spatial Floorplan RF Coverage Heatmap (Measured RSSI)</text>',
        '<line x1="24" y1="30" x2="536" y2="30" stroke="#e2e8f0" stroke-width="1"/>',
    ]
    for p in points[:64]:
        px = pad + int(((p.x - min_x) / span_x) * (w - 2 * pad))
        py = 42 + int(((p.y - min_y) / span_y) * (h - 68))
        col = _rssi_color(p.rssi_dbm)
        circles.append(f'<circle cx="{px}" cy="{py}" r="18" fill="{col}" fill-opacity="0.28"/>')
        circles.append(f'<circle cx="{px}" cy="{py}" r="5" fill="{col}" stroke="#ffffff" stroke-width="1"/>')
        lbl = f"{html.escape(p.zone or p.ssid)} ({p.rssi_dbm})"
        circles.append(f'<text x="{px + 8}" y="{py + 3}" font-family="Segoe UI, Arial" font-size="9.5" fill="#1e293b">{lbl}</text>')
    circles.append('<text x="14" y="208" font-family="Segoe UI, Arial" font-size="9.5" fill="#475569">Legend: Green >= -55 dBm | Yellow -56..-67 | Orange -68..-75 | Red &lt; -75 dBm (Dead-Zone)</text>')
    circles.append("</svg>")
    return "\n".join(circles)


class WirelessMappingModule(BaseWirelessModule):
    """M12: Builds SSID-to-BSSID maps, channel/band distributions, spatial RSSI heatmaps, and SVGs."""

    module_id = "M12"
    module_name = "Wireless Network Mapping & Visualization"

    @staticmethod
    def build_topology_artifacts(
        *,
        access_points: list[AccessPointRecord] | None = None,
        bluetooth_devices: list[BluetoothDeviceRecord] | None = None,
        survey_points: list[SpatialSurveyPoint | dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Pure read-only helper returning SSID/BSSID maps, distributions, and SVG visualizations."""
        aps = list(access_points or [])
        bts = list(bluetooth_devices or [])
        pts = [p if isinstance(p, SpatialSurveyPoint) else SpatialSurveyPoint.model_validate(p) for p in (survey_points or [])]

        ssid_bssid: dict[str, list[dict[str, Any]]] = defaultdict(list)
        channel_dist: Counter[str] = Counter()
        band_dist: Counter[str] = Counter()
        rssi_tiers: Counter[str] = Counter()
        rogue_map: list[dict[str, Any]] = []
        guest_vs_corp: dict[str, list[str]] = {"corporate": [], "guest": [], "other": []}

        for ap in aps:
            ssid_bssid[ap.ssid].append(
                {
                    "bssid": ap.bssid,
                    "band": ap.band.value,
                    "channel": ap.channel,
                    "rssi_dbm": ap.rssi_dbm,
                    "security": ap.security_mode,
                    "classification": ap.rogue_classification.value,
                }
            )
            channel_dist[f"{ap.band.value} Ch {ap.channel}"] += 1
            band_dist[ap.band.value] += 1
            if ap.rssi_dbm is not None:
                if ap.rssi_dbm >= -55:
                    rssi_tiers["Strong (>= -55 dBm)"] += 1
                elif ap.rssi_dbm >= -72:
                    rssi_tiers["Moderate (-56 to -72 dBm)"] += 1
                else:
                    rssi_tiers["Weak (< -72 dBm)"] += 1
            if ap.rogue_classification in (RogueClassification.CONFIRMED_ROGUE, RogueClassification.SUSPICIOUS):
                rogue_map.append(
                    {
                        "ssid": ap.ssid,
                        "bssid": ap.bssid,
                        "classification": ap.rogue_classification.value,
                        "reason": ap.rogue_reason,
                    }
                )
            if ap.network_role in ("corporate", "guest"):
                if ap.ssid not in guest_vs_corp[ap.network_role]:
                    guest_vs_corp[ap.network_role].append(ap.ssid)
            else:
                if ap.ssid not in guest_vs_corp["other"]:
                    guest_vs_corp["other"].append(ap.ssid)

        return {
            "ssid_to_bssid": dict(ssid_bssid),
            "channel_distribution": dict(channel_dist),
            "band_distribution": dict(band_dist),
            "rssi_tiers": dict(rssi_tiers),
            "rogue_map": rogue_map,
            "guest_vs_corporate": guest_vs_corp,
            "bluetooth_count": len(bts),
            "survey_points_count": len(pts),
            "channel_svg": _render_channel_svg(dict(channel_dist)),
            "topology_svg": _render_topology_svg(aps, len(bts)),
            "heatmap_svg": _render_spatial_heatmap_svg(pts),
        }

    def run(
        self,
        engagement: EngagementRecord,
        *,
        access_points: list[AccessPointRecord] | None = None,
        bluetooth_devices: list[BluetoothDeviceRecord] | None = None,
        survey_points: list[SpatialSurveyPoint | dict[str, Any]] | None = None,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        aps = list(access_points or (self.storage.list_access_points(engagement.engagement_id) if self.storage else []))
        bts = list(bluetooth_devices or (self.storage.list_bluetooth_devices(engagement.engagement_id) if self.storage else []))
        topology = self.build_topology_artifacts(
            access_points=aps, bluetooth_devices=bts, survey_points=survey_points
        )

        ev_payload = {
            "ssid_count": len(topology["ssid_to_bssid"]),
            "ap_radio_count": len(aps),
            "bluetooth_count": len(bts),
            "survey_points_count": topology["survey_points_count"],
            "channel_distribution": topology["channel_distribution"],
            "band_distribution": topology["band_distribution"],
            "rssi_tiers": topology["rssi_tiers"],
            "rogue_map": topology["rogue_map"],
            "guest_vs_corporate": topology["guest_vs_corporate"],
            "ssid_to_bssid": topology["ssid_to_bssid"],
        }
        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="wireless_topology_map",
            title="Wireless Network Topology & Distribution Map",
            content=ev_payload,
            detection_method=DetectionMethod.PASSIVE_OS_SCAN,
            filename_hint="m12_topology_map.json",
        )

        mapped_cnt = len(aps) + len(bts)
        result = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status="COMPLETED" if mapped_cnt > 0 else "NOT_APPLICABLE",
            assets_discovered=mapped_cnt,
            assets_in_scope=mapped_cnt,
            assets_eligible=mapped_cnt,
            assets_tested=mapped_cnt,
            assets_assessed_ok=mapped_cnt,
            coverage_pct=100.0 if mapped_cnt > 0 else 0.0,
            detection_tiers_used=[DetectionMethod.PASSIVE_OS_SCAN],
            evidence_items=[ev],
            artifacts=topology,
            summary=(
                f"Mapped {len(topology['ssid_to_bssid'])} SSID(s), {len(aps)} BSSID(s), "
                f"and {len(bts)} Bluetooth device(s)."
            ),
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(result)
        self.log_audit(engagement.engagement_id, "wireless_map", details=result.summary)
        return result
