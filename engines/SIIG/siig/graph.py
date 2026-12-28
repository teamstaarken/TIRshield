"""Two-signal entity matching, relationship graph builder, and inline SVG renderer."""

from __future__ import annotations

import html
import json
import math
from typing import Any

from siig.adapters.domain_intel import FREE_WEBMAIL_DOMAINS
from siig.schemas import (
    CorrelationLink,
    Finding,
    GraphEdge,
    GraphNode,
    RelationshipGraph,
    TargetInput,
)

# Entity types anchored on a unique identifier (domain, IP, E.164 phone, email, CIN, GSTIN)
_ANCHOR_PLATFORMS: frozenset[str] = frozenset(
    {
        "siig_phone_parser",
        "Twilio Lookup v2",
        "Numverify",
        "phone_indicator_hashes",
        "india_numbering_plan",
        "Gravatar",  # when entity_type == "email" (SHA-256)
        "OpenPGP Keyserver",
        "GitHub (public email)",
        "Mozilla Accounts",
        "Duolingo",
        "Have I Been Pwned",
        "Google / Workspace Profile",
        "dns_posture",
        "rdap",
        "crt.sh (CT logs)",
        "security.txt",
        "Wayback Machine CDX",
        "urlscan.io",
        "Public Web & Tech Headers",
        "Scoped DNS Subdomains",
        "Lookalike Domain (Active DNS)",
        "Shodan InternetDB",
        "Shodan API",
        "Censys API",
        "MCA CIN Decoder",
        "GSTIN Checksum & PAN Decoder",
        "GSTIN GSP API",
    }
)


def _target_anchors(target: TargetInput) -> list[tuple[str, str]]:
    """Return (signal_tag, lowercase_substring) pairs for corroborating ambiguous matches."""
    anchors: list[tuple[str, str]] = []
    if target.email is not None:
        anchors.append((f"email:{target.email.normalized}", target.email.normalized))
        if target.email.domain not in FREE_WEBMAIL_DOMAINS:
            anchors.append((f"domain:{target.email.domain}", target.email.domain))
    if target.domain is not None:
        tag = f"domain:{target.domain.normalized}"
        if (tag, target.domain.normalized) not in anchors:
            anchors.append((tag, target.domain.normalized))
    if target.phone is not None:
        anchors.append((f"phone:{target.phone.e164}", target.phone.national_number))
    if target.company is not None:
        if target.company.cin is not None:
            anchors.append((f"cin:{target.company.cin.cin}", target.company.cin.cin.lower()))
        if target.company.gstin is not None:
            anchors.append((f"gstin:{target.company.gstin.gstin}", target.company.gstin.gstin.lower()))
            anchors.append((f"pan:{target.company.gstin.pan}", target.company.gstin.pan.lower()))
        if target.company.core_name and len(target.company.core_name) >= 3:
            anchors.append(
                (f"company:{target.company.core_name.lower()}", target.company.core_name.lower())
            )
    return anchors


def apply_two_signal_matching(target: TargetInput, findings: list[Finding]) -> list[Finding]:
    """Enforce two independent signals before treating ambiguous name/handle hits as corroborated.

    Unique-ID checks (e.g. phone E.164, email SHA-256, domain DNS/RDAP, CIN/GSTIN) remain
    corroborated. Ambiguous name/handle/news/search matches require at least two independent
    signals (e.g. handle + target domain, company + CIN, or Gravatar/GitHub email profile link)
    to receive `corroborated=True`; otherwise they are marked `corroborated=False` and capped.
    """
    anchors = _target_anchors(target)

    # Pre-collect verified cross-hints from email_profiles (e.g. Gravatar preferred_username, GitHub login)
    verified_email_handles: set[str] = set()
    positive_platforms_by_source: dict[str, set[str]] = {}
    for f in findings:
        if f.exists is True:
            positive_platforms_by_source.setdefault(f.platform.strip().lower(), set()).add(f.source_tool)
        if f.entity_type == "email" and f.exists is True:
            pref = str(f.metadata.get("preferred_username") or "").strip().lower()
            if pref:
                verified_email_handles.add(pref)
            for m in f.metadata.get("matches") or []:
                if isinstance(m, dict) and m.get("login"):
                    verified_email_handles.add(str(m["login"]).strip().lower())

    updated: list[Finding] = []
    for f in findings:
        signals = list(dict.fromkeys(f.signals))
        is_anchor_check = (
            (f.platform in _ANCHOR_PLATFORMS and not (f.platform == "Gravatar" and f.entity_type == "username"))
            or f.entity_type in {"phone", "domain", "service", "cin", "gstin"}
            or (f.entity_type == "email" and f.platform in {"Gravatar", "OpenPGP Keyserver", "GitHub (public email)", "Mozilla Accounts", "Duolingo", "Have I Been Pwned", "Google / Workspace Profile"})
            or (f.platform == "india_public_records")
        )

        # Even if not a positive hit, preserve provenance signals cleanly.
        if f.exists is not True or is_anchor_check:
            updated.append(f.model_copy(update={"signals": signals, "corroborated": True}))
            continue

        # Scan text fields inside finding URL + metadata for independent corroborating anchors.
        haystack = json.dumps({"url": f.url, "metadata": f.metadata}, default=str).lower()
        for tag, needle in anchors:
            if needle in haystack and tag not in signals:
                signals.append(tag)

        # Check handle-level cross-verification from email_profiles or multiple independent tools.
        handle_val = str(f.metadata.get("handle") or f.metadata.get("login") or "").strip().lower()
        if handle_val and handle_val in verified_email_handles:
            hint_sig = f"verified_email_handle:{handle_val}"
            if hint_sig not in signals:
                signals.append(hint_sig)

        tools_for_platform = positive_platforms_by_source.get(f.platform.strip().lower(), set())
        if len(tools_for_platform) >= 2:
            cross_sig = f"cross_tool:{'+'.join(sorted(tools_for_platform))}"
            if cross_sig not in signals:
                signals.append(cross_sig)

        # Also count an explicit MCA CIN inside company metadata as a strong second anchor.
        if f.metadata.get("cin"):
            cin_sig = f"cin:{str(f.metadata['cin']).upper()}"
            if cin_sig not in signals:
                signals.append(cin_sig)

        corroborated = len(signals) >= 2
        new_conf = f.confidence if corroborated else min(f.confidence, 0.55)
        new_meta = dict(f.metadata)
        new_meta["matching_rule"] = (
            "two_signal_corroborated" if corroborated else "single_signal_unverified"
        )
        updated.append(
            f.model_copy(
                update={
                    "signals": signals,
                    "corroborated": corroborated,
                    "confidence": new_conf,
                    "metadata": new_meta,
                }
            )
        )
    return updated


def build_relationship_graph(
    target: TargetInput,
    findings: list[Finding],
    correlations: list[CorrelationLink],
) -> RelationshipGraph:
    """Construct a structured node/edge graph across target entities, domains, companies & findings."""
    nodes_map: dict[str, GraphNode] = {}
    edges: list[GraphEdge] = []
    seen_edges: set[tuple[str, str, str]] = set()

    def _add_node(node_id: str, label: str, entity_type: str, verified: bool = True, **meta: Any) -> None:
        if node_id not in nodes_map:
            nodes_map[node_id] = GraphNode(
                id=node_id,
                label=label,
                entity_type=entity_type,
                verified=verified,
                metadata=meta,
            )

    def _add_edge(src: str, dst: str, relation: str, confidence: float, verified: bool, evidence: str) -> None:
        if src == dst:
            return
        key = (src, dst, relation)
        if key in seen_edges:
            return
        seen_edges.add(key)
        edges.append(
            GraphEdge(
                source=src,
                target=dst,
                relation=relation,
                confidence=confidence,
                verified=verified,
                evidence=evidence,
            )
        )

    # Seed primary target entity nodes
    primary_org_node: str | None = None
    if target.company is not None:
        if target.company.normalized_name:
            primary_org_node = f"company:{target.company.normalized_name.lower()}"
            _add_node(primary_org_node, target.company.normalized_name, "company", verified=True)
        if target.company.cin is not None:
            cin_id = f"cin:{target.company.cin.cin}"
            _add_node(cin_id, target.company.cin.cin, "cin", verified=True)
            if primary_org_node:
                _add_edge(primary_org_node, cin_id, "company_registration", 0.98, True, "Target CIN")
        if target.company.gstin is not None:
            gst_id = f"gstin:{target.company.gstin.gstin}"
            _add_node(gst_id, target.company.gstin.gstin, "gstin", verified=True)
            if primary_org_node:
                _add_edge(primary_org_node, gst_id, "tax_registration", 0.98, True, "Target GSTIN")

    if target.domain is not None:
        dom_id = f"domain:{target.domain.normalized}"
        _add_node(dom_id, target.domain.normalized, "domain", verified=True)
        if primary_org_node:
            _add_edge(primary_org_node, dom_id, "organization_domain", 0.9, True, "Supplied target domain")

    if target.email is not None:
        em_id = f"email:{target.email.normalized}"
        _add_node(em_id, target.email.normalized, "email", verified=True)
        dom_id = f"domain:{target.email.domain}"
        _add_node(dom_id, target.email.domain, "domain", verified=True)
        _add_edge(em_id, dom_id, "shared_domain_context", 1.0, True, "Email domain")

    if target.phone is not None:
        ph_id = f"phone:{target.phone.e164}"
        _add_node(ph_id, target.phone.e164, "phone", verified=True)

    for seed in target.profile_urls:
        if seed.handle:
            _add_node(f"username:{seed.handle}", f"{seed.platform}: @{seed.handle}", "username", verified=True)
        else:
            _add_node(f"profile:{seed.url}", f"{seed.platform} seed", "record", verified=True)

    # Add correlation edges
    for link in correlations:
        if link.source_entity not in nodes_map:
            src_type = link.source_entity.split(":", 1)[0]
            _add_node(link.source_entity, link.source_entity, src_type, verified=link.verified)
        if link.target_entity not in nodes_map:
            dst_type = link.target_entity.split(":", 1)[0]
            _add_node(link.target_entity, link.target_entity, dst_type, verified=link.verified)
        _add_edge(
            link.source_entity,
            link.target_entity,
            link.relation,
            link.confidence,
            link.verified,
            link.evidence,
        )

    # Add high-signal findings to the graph (lookalikes, services, positive profiles, news, regulatory)
    for f in findings:
        if f.exists is not True:
            continue
        if f.platform == "Lookalike Domain (Active DNS)" and f.metadata.get("lookalike_domain"):
            look = str(f.metadata["lookalike_domain"])
            src = f"domain:{f.metadata.get('target_domain', target.effective_domain or '')}"
            dst = f"domain:{look}"
            _add_node(src, src.split(":", 1)[-1], "domain", verified=True)
            _add_node(dst, look, "lookalike", verified=True, phishing_risk=f.metadata.get("phishing_risk"))
            _add_edge(src, dst, "lookalike_risk", f.confidence, True, f"Active DNS lookalike ({f.metadata.get('phishing_risk')} risk)")
        elif f.entity_type == "service" and f.metadata.get("ip"):
            ip = str(f.metadata["ip"])
            dst = f"service:{ip}"
            _add_node(dst, ip, "service", verified=True, ports=f.metadata.get("ports"))
            src = f"domain:{target.effective_domain}" if target.effective_domain else (f.signals[0] if f.signals else "")
            if src:
                _add_node(src, src.split(":", 1)[-1], src.split(":", 1)[0], verified=True)
                _add_edge(src, dst, "exposed_service", f.confidence, True, f"Observed via {f.platform}")
        elif f.entity_type == "username" and f.metadata.get("handle"):
            handle = str(f.metadata["handle"]).lower()
            h_node = f"username:{handle}"
            p_node = f"profile:{f.platform}:{handle}"
            _add_node(h_node, f"@{handle}", "username", verified=f.corroborated)
            _add_node(p_node, f"{f.platform} ({handle})", "profile", verified=f.corroborated)
            _add_edge(
                h_node,
                p_node,
                "cross_tool_match" if f.corroborated else "tentative_profile",
                f.confidence,
                f.corroborated,
                f"{f.platform} ({'2+ signals' if f.corroborated else '1 signal — verify'})",
            )
        elif f.entity_type in {"news", "regulatory"} or f.metadata.get("kind") in {"commit_leak_clue", "code_leak_clue"}:
            short_title = str(f.metadata.get("title") or f.platform)[:48]
            rec_node = f"{f.entity_type}:{f.platform}:{short_title}"
            _add_node(rec_node, f"{f.platform}: {short_title}", f.entity_type, verified=f.corroborated)
            anchor = f.signals[0] if f.signals else (primary_org_node or (f"domain:{target.effective_domain}" if target.effective_domain else ""))
            if anchor:
                if anchor not in nodes_map:
                    _add_node(anchor, anchor.split(":", 1)[-1], anchor.split(":", 1)[0], verified=True)
                rel = "code_or_leak_mention" if "leak" in str(f.metadata.get("kind", "")) else "news_or_regulatory_mention"
                _add_edge(anchor, rec_node, rel, f.confidence, f.corroborated, f"Source: {f.platform}")

    return RelationshipGraph(nodes=list(nodes_map.values()), edges=edges)


def render_graph_svg(graph: RelationshipGraph) -> str:
    """Render a clean, self-contained SVG diagram of the RelationshipGraph (zero JS/CDN)."""
    if not graph.nodes:
        return ""

    max_nodes = min(len(graph.nodes), 24)
    nodes = graph.nodes[:max_nodes]
    node_ids = {n.id for n in nodes}
    edges = [e for e in graph.edges if e.source in node_ids and e.target in node_ids]

    width, height = 860, 420
    cx, cy = width / 2.0, height / 2.0
    radius_x, radius_y = 330.0, 155.0

    # Place target anchor nodes closer to center, secondary findings on outer ring.
    core_types = {"company", "domain", "email", "phone", "cin", "gstin"}
    core_nodes = [n for n in nodes if n.entity_type in core_types]
    outer_nodes = [n for n in nodes if n.entity_type not in core_types]

    coords: dict[str, tuple[float, float]] = {}
    if len(core_nodes) == 1:
        coords[core_nodes[0].id] = (cx, cy)
    else:
        for idx, n in enumerate(core_nodes):
            angle = (2 * math.pi * idx) / max(len(core_nodes), 1)
            coords[n.id] = (cx + 125.0 * math.cos(angle), cy + 68.0 * math.sin(angle))

    for idx, n in enumerate(outer_nodes):
        angle = (2 * math.pi * idx) / max(len(outer_nodes), 1)
        coords[n.id] = (cx + radius_x * math.cos(angle), cy + radius_y * math.sin(angle))

    palette = {
        "company": "#0f766e",
        "domain": "#0369a1",
        "email": "#1d4ed8",
        "phone": "#6d28d9",
        "cin": "#047857",
        "gstin": "#047857",
        "username": "#b45309",
        "profile": "#0284c7",
        "lookalike": "#dc2626",
        "service": "#9333ea",
        "news": "#475569",
        "regulatory": "#b91c1c",
    }

    parts: list[str] = [
        f'<svg viewBox="0 0 {width} {height}" width="100%" height="360" '
        'xmlns="http://www.w3.org/2000/svg" style="background:#f8fafc;border:1px solid #cbd5e1;border-radius:8px;">'
    ]
    for e in edges:
        x1, y1 = coords[e.source]
        x2, y2 = coords[e.target]
        dash = "" if e.verified else ' stroke-dasharray="5,4"'
        stroke = "#64748b" if e.verified else "#f59e0b"
        parts.append(
            f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" '
            f'stroke="{stroke}" stroke-width="1.6"{dash} opacity="0.8"/>'
        )
        mx, my = (x1 + x2) / 2.0, (y1 + y2) / 2.0
        rel_lbl = html.escape(e.relation.replace("_", " "))
        parts.append(
            f'<text x="{mx:.1f}" y="{my:.1f}" font-size="9" fill="#475569" text-anchor="middle">{rel_lbl}</text>'
        )

    for n in nodes:
        nx, ny = coords[n.id]
        fill = palette.get(n.entity_type, "#334155")
        border = "#0f172a" if n.verified else "#f59e0b"
        label = html.escape(n.label[:24] + ("…" if len(n.label) > 24 else ""))
        parts.append(
            f'<g><circle cx="{nx:.1f}" cy="{ny:.1f}" r="18" fill="{fill}" stroke="{border}" stroke-width="2"/>'
            f'<text x="{nx:.1f}" y="{ny + 30:.1f}" font-size="10.5" font-weight="600" fill="#0f172a" text-anchor="middle">{label}</text></g>'
        )

    parts.append("</svg>")
    return "".join(parts)
