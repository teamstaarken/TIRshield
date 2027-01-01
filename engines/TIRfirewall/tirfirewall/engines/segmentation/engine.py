"""Network segmentation engine (Module M10) with Mermaid & SVG diagram generation."""

from __future__ import annotations

import ipaddress

from tirfirewall.core.constants import ANY_TOKENS, RiskDomain, Severity, ZoneCategory
from tirfirewall.core.finding import Finding, SegmentationScore
from tirfirewall.core.models import NormalizedFirewallConfig
from tirfirewall.security.sanitize import escape_html_text


def _zone_cat_map(norm: NormalizedFirewallConfig) -> dict[str, ZoneCategory]:
    return {z.name: z.category for z in norm.zones}


def generate_segmentation_diagrams(norm: NormalizedFirewallConfig) -> tuple[str, str]:
    """Generate both Mermaid flowchart and self-contained escaped SVG zone diagram."""
    if not norm.zones and not norm.rules:
        return "", ""

    zone_names: list[str] = [z.name for z in norm.zones]
    for r in norm.rules:
        if r.enabled:
            for zn in (*r.source_zones, *r.destination_zones):
                if zn not in zone_names and zn.lower() not in ANY_TOKENS:
                    zone_names.append(zn)
    zone_names = zone_names[:18]

    edges: dict[tuple[str, str], str] = {}
    for r in norm.rules:
        if not r.enabled:
            continue
        for sz in r.source_zones or ["any"]:
            for dz in r.destination_zones or ["any"]:
                s_clean = "ANY" if sz.lower() in ANY_TOKENS else sz
                d_clean = "ANY" if dz.lower() in ANY_TOKENS else dz
                if s_clean == d_clean:
                    continue
                cur = edges.get((s_clean, d_clean))
                if r.action == "allow":
                    edges[(s_clean, d_clean)] = "allow"
                elif cur is None:
                    edges[(s_clean, d_clean)] = "deny"

    # Mermaid
    m_lines = ["flowchart LR"]
    id_map = {z: f"Z{idx}" for idx, z in enumerate(sorted(set(zone_names) | {k[0] for k in edges} | {k[1] for k in edges}))}
    zcat = _zone_cat_map(norm)
    for z, zid in id_map.items():
        label = z.replace('"', "'")
        cat = zcat.get(z, ZoneCategory.UNKNOWN).value
        m_lines.append(f'    {zid}["{label} ({cat})"]')
    for (sz, dz), act in list(edges.items())[:40]:
        if act == "allow":
            m_lines.append(f"    {id_map[sz]} -->|ALLOW| {id_map[dz]}")
        else:
            m_lines.append(f"    {id_map[sz]} -.->|DENY| {id_map[dz]}")
    mermaid = "\n".join(m_lines)

    # Self-contained SVG (all labels strictly HTML-escaped!)
    nodes = list(id_map.keys())
    if not nodes:
        return mermaid, ""
    cols = min(4, max(2, len(nodes)))
    width = max(560, cols * 190 + 40)
    rows = (len(nodes) + cols - 1) // cols
    height = max(200, rows * 115 + 60)
    pos: dict[str, tuple[int, int]] = {}
    color_map = {
        ZoneCategory.UNTRUST: "#B91C1C",
        ZoneCategory.DMZ: "#D97706",
        ZoneCategory.INTERNAL: "#1D4ED8",
        ZoneCategory.CRITICAL: "#7C2D12",
        ZoneCategory.MANAGEMENT: "#6D28D9",
        ZoneCategory.GUEST: "#0F766E",
        ZoneCategory.OT: "#9A3412",
        ZoneCategory.CLOUD: "#0369A1",
        ZoneCategory.VPN: "#4338CA",
        ZoneCategory.UNKNOWN: "#475569",
    }
    svg_parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="100%" style="max-width:{width}px;background:#F8FAFC;border:1px solid #CBD5E1;border-radius:6px">',
        '<defs><marker id="arrAllow" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto"><path d="M0,0 L0,6 L8,3 z" fill="#16A34A"/></marker>'
        '<marker id="arrDeny" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto"><path d="M0,0 L0,6 L8,3 z" fill="#DC2626"/></marker></defs>',
        f'<text x="16" y="24" font-family="sans-serif" font-size="13" font-weight="bold" fill="#0F2B46">Zone Segmentation Flow — {escape_html_text(norm.asset.hostname)}</text>',
    ]
    for i, z in enumerate(nodes):
        row_idx, col_idx = divmod(i, cols)
        cx = 95 + col_idx * 185
        cy = 78 + row_idx * 105
        pos[z] = (cx, cy)
    for (sz, dz), act in list(edges.items())[:35]:
        x1, y1 = pos[sz]
        x2, y2 = pos[dz]
        if act == "allow":
            svg_parts.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="#16A34A" stroke-width="1.8" marker-end="url(#arrAllow)" opacity="0.8"/>')
        else:
            svg_parts.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="#DC2626" stroke-width="1.3" stroke-dasharray="5,4" marker-end="url(#arrDeny)" opacity="0.7"/>')
    for z, (cx, cy) in pos.items():
        cat = zcat.get(z, ZoneCategory.UNKNOWN)
        fill = color_map.get(cat, "#475569")
        svg_parts.append(f'<rect x="{cx-68}" y="{cy-22}" width="136" height="44" rx="8" fill="{fill}" stroke="#FFFFFF" stroke-width="2"/>')
        svg_parts.append(f'<text x="{cx}" y="{cy-2}" text-anchor="middle" font-family="sans-serif" font-size="11" font-weight="bold" fill="#FFFFFF">{escape_html_text(z[:18])}</text>')
        svg_parts.append(f'<text x="{cx}" y="{cy+13}" text-anchor="middle" font-family="sans-serif" font-size="9" fill="#E2E8F0">{escape_html_text(cat.value.upper())}</text>')
    svg_parts.append("</svg>")
    return mermaid, "\n".join(svg_parts)


def analyze_segmentation(norm: NormalizedFirewallConfig) -> tuple[list[Finding], str, str, SegmentationScore]:
    """Evaluate zone separation, VLAN hygiene, east-west/IPv6/VPN isolation & effectiveness score."""
    findings: list[Finding] = []
    mermaid, svg = generate_segmentation_diagrams(norm)

    if norm.asset.assessment_profile.value == "waf":
        return findings, mermaid, svg, SegmentationScore(notes=["WAF profile: L3/L4 network segmentation score not applicable."])

    # SEG-001: Flat / single-zone network
    if len(norm.zones) == 1 and len(norm.interfaces) >= 2:
        findings.append(Finding(
            check_id="SEG-001", module_id="M10",
            title="Flat Network — Multiple Interfaces Assigned to Single Zone",
            asset_id=norm.asset.asset_id, asset_hostname=norm.asset.hostname,
            asset_vendor=norm.asset.vendor, asset_model=norm.asset.model or norm.asset.platform,
            target="single_zone",
            severity=Severity.MEDIUM, risk_domain=RiskDomain.SEGMENTATION, cwe="CWE-284",
            observation=f"Only one security zone ('{norm.zones[0].name}') spans {len(norm.interfaces)} interfaces.",
            technical_evidence=f"zones={[z.name for z in norm.zones]}, interfaces={[i.name for i in norm.interfaces]}",
            security_impact="Eliminates zone-based trust boundaries and promotes unrestricted lateral movement.",
            business_impact="Broader blast radius during ransomware or endpoint compromise.",
            recommendation="Segment interfaces into distinct zones (UNTRUST, DMZ, INTERNAL, CRITICAL, MGMT, GUEST, OT).",
        ))

    # SEG-002: Zone with intra-zone allow
    for z in norm.zones:
        if z.default_intrazone_action == "allow" and z.category in (ZoneCategory.DMZ, ZoneCategory.CRITICAL, ZoneCategory.OT):
            findings.append(Finding(
                check_id="SEG-002", module_id="M10",
                title=f"Intra-Zone Default Allow on Sensitive Zone ({z.name})",
                asset_id=norm.asset.asset_id, asset_hostname=norm.asset.hostname,
                asset_vendor=norm.asset.vendor, asset_model=norm.asset.model or norm.asset.platform,
                target=f"intrazone:{z.name}",
                severity=Severity.MEDIUM, risk_domain=RiskDomain.SEGMENTATION, cwe="CWE-284",
                observation=f"Sensitive zone '{z.name}' ({z.category.value}) allows intra-zone traffic by default.",
                technical_evidence=f"zone={z.name}, default_intrazone_action=allow",
                security_impact="Hosts within the DMZ/critical/OT zone can communicate laterally without firewall enforcement.",
                business_impact="Single compromised DMZ or OT host can pivot freely across peer systems.",
                recommendation="Switch intra-zone action to 'deny' and explicitly permit only required peer-to-peer flows.",
            ))

    # SEG-003: Management network not isolated
    has_mgmt_zone = any(z.category == ZoneCategory.MANAGEMENT for z in norm.zones)
    if norm.zones and not has_mgmt_zone and len(norm.interfaces) >= 2:
        findings.append(Finding(
            check_id="SEG-003", module_id="M10",
            title="No Dedicated Management Security Zone Detected",
            asset_id=norm.asset.asset_id, asset_hostname=norm.asset.hostname,
            asset_vendor=norm.asset.vendor, asset_model=norm.asset.model or norm.asset.platform,
            target="mgmt_zone_missing",
            severity=Severity.MEDIUM, risk_domain=RiskDomain.SEGMENTATION, cwe="CWE-284",
            observation="Configuration does not show a dedicated out-of-band management zone.",
            technical_evidence=f"zones={[z.name for z in norm.zones]}",
            security_impact="Management traffic shares broadcast domains/zones with production or user data planes.",
            business_impact="Increased exposure to lateral pivoting from user workstations.",
            recommendation="Isolate firewall and infrastructure management onto a dedicated OOB management VLAN/zone.",
        ))

    # SEG-004: Native/default VLAN 1 usage or unrestricted trunk
    for iface in norm.interfaces:
        if iface.vlan_id == 1:
            findings.append(Finding(
                check_id="SEG-004", module_id="M10",
                title=f"Default VLAN 1 Used on Interface ({iface.name})",
                asset_id=norm.asset.asset_id, asset_hostname=norm.asset.hostname,
                asset_vendor=norm.asset.vendor, asset_model=norm.asset.model or norm.asset.platform,
                target=f"vlan1:{iface.name}",
                severity=Severity.LOW, risk_domain=RiskDomain.SEGMENTATION, cwe="CWE-1188",
                observation=f"Interface '{iface.name}' is assigned to default VLAN 1.",
                technical_evidence=f"interface={iface.name}, vlan_id=1",
                security_impact="Default VLAN 1 increases exposure to VLAN-hopping/misconfiguration risks.",
                business_impact="Weakened Layer-2 hygiene.",
                recommendation="Move operational traffic to dedicated non-default VLAN IDs.",
                remediation_priority="P3 - Backlog",
            ))

    # SEG-005: Overlapping interface subnets
    nets: list[tuple[str, ipaddress.IPv4Network | ipaddress.IPv6Network]] = []
    for iface in norm.interfaces:
        for ip_s in iface.ip_addresses:
            try:
                nets.append((iface.name, ipaddress.ip_network(ip_s, strict=False)))
            except ValueError:
                pass
    for i in range(len(nets)):
        for j in range(i + 1, len(nets)):
            n1, net1 = nets[i]
            n2, net2 = nets[j]
            if n1 != n2 and net1.version == net2.version and net1.overlaps(net2):
                findings.append(Finding(
                    check_id="SEG-005", module_id="M10",
                    title=f"Overlapping Interface Subnets ({n1} vs {n2})",
                    asset_id=norm.asset.asset_id, asset_hostname=norm.asset.hostname,
                    asset_vendor=norm.asset.vendor, asset_model=norm.asset.model or norm.asset.platform,
                    target=f"overlap:{n1}:{n2}",
                    severity=Severity.MEDIUM, risk_domain=RiskDomain.SEGMENTATION, cwe="CWE-1188",
                    observation=f"Interfaces '{n1}' ({net1}) and '{n2}' ({net2}) have overlapping subnets.",
                    technical_evidence=f"{n1}={net1}, {n2}={net2}",
                    security_impact="Ambiguous routing undermines zone isolation and policy enforcement.",
                    business_impact="Connectivity anomalies and misrouted sensitive traffic.",
                    recommendation="Assign non-overlapping CIDR blocks to each security zone and interface.",
                ))

    # Gap 10: Quantified Segmentation Effectiveness Score
    z_cats = {z.category for z in norm.zones}
    seg_deductions = sum(18 if f.severity == Severity.HIGH else (10 if f.severity == Severity.MEDIUM else 4) for f in findings)
    ev_factors = [bool(norm.zones), bool(norm.interfaces), bool(norm.rules), bool(norm.routes)]
    ev_complete = round((sum(1 for x in ev_factors if x) / len(ev_factors)) * 100.0, 1)
    seg_score_val = round(max(0.0, 100.0 - seg_deductions), 1) if norm.zones else None
    notes: list[str] = []
    if ZoneCategory.OT in z_cats:
        notes.append("OT/ICS zone detected — confirm strict IT/OT unidirectional or jump-host boundary.")
    if norm.ipv6_enabled_on_interfaces:
        ipv6_rules_cnt = sum(1 for r in norm.rules if r.ip_version in ("ipv6", "dual"))
        ipv6_seg = ipv6_rules_cnt > 0
        if not ipv6_seg:
            notes.append("IPv6 enabled on interfaces without corresponding IPv6 segmentation policies.")
    else:
        ipv6_seg = None
    seg_report = SegmentationScore(
        score=seg_score_val,
        evidence_completeness_percent=ev_complete,
        evaluated_paths=len([r for r in norm.rules if r.enabled]),
        isolated_critical_tiers=ZoneCategory.CRITICAL in z_cats if norm.zones else None,
        dmz_isolated=ZoneCategory.DMZ in z_cats if norm.zones else None,
        guest_isolated=ZoneCategory.GUEST in z_cats if norm.zones else None,
        mgmt_isolated=has_mgmt_zone if norm.zones else None,
        ipv6_segmented=ipv6_seg,
        notes=notes,
    )
    return findings, mermaid, svg, seg_report
