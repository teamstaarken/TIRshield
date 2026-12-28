(() => {
  "use strict";
  const state = { engagementId: "", assets: [], findings: [], topology: { nodes: [], edges: [] } };

  const el = (id) => document.getElementById(id);
  const mk = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  };
  const clear = (node) => { while (node.firstChild) node.removeChild(node.firstChild); };
  const svgEl = (tag, attrs) => {
    const n = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, String(v));
    return n;
  };

  async function api(path) {
    const resp = await fetch(path);
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    return resp.json();
  }

  function renderBars(container, map, colorFn) {
    clear(container);
    const entries = Object.entries(map || {});
    if (!entries.length) { container.appendChild(mk("p", "muted small", "No data.")); return; }
    const maxVal = Math.max(1, ...entries.map(([, v]) => v));
    for (const [k, v] of entries) {
      const row = mk("div", "bar-row");
      row.appendChild(mk("span", "", k));
      const track = mk("div", "bar-track");
      const fill = mk("div", "bar-fill");
      fill.style.width = `${Math.round((v / maxVal) * 100)}%`;
      fill.style.background = colorFn(k);
      track.appendChild(fill);
      row.appendChild(track);
      row.appendChild(mk("strong", "", v));
      container.appendChild(row);
    }
  }

  function renderTable(tableEl, headers, rows) {
    const thead = tableEl.querySelector("thead");
    const tbody = tableEl.querySelector("tbody");
    clear(thead); clear(tbody);
    const htr = mk("tr");
    for (const h of headers) htr.appendChild(mk("th", "", h));
    thead.appendChild(htr);
    for (const cells of rows) {
      const tr = mk("tr");
      for (const c of cells) {
        const td = mk("td");
        if (c instanceof Node) td.appendChild(c);
        else td.textContent = c ?? "—";
        tr.appendChild(td);
      }
      tbody.appendChild(tr);
    }
  }

  function renderOverview(dash) {
    el("page-subtitle").textContent = `${dash.engagement.client_name} — ${dash.engagement.assessment_name} (${dash.engagement.profile})`;
    const kpi = dash.kpis;
    const grid = el("kpi-grid"); clear(grid);
    const cards = [
      ["Total Assets", kpi.total_assets, ""],
      ["Critical", kpi.by_severity.critical, "crit"],
      ["High", kpi.by_severity.high, "high"],
      ["Medium", kpi.by_severity.medium, "med"],
      ["CISA KEV", kpi.kev_count, "crit"],
      ["Seg. Gaps", kpi.segmentation_gaps, "high"],
      ["Attack Paths", kpi.attack_paths, "med"],
      ["OT Protected", kpi.ot_protected, "ok"],
    ];
    for (const [label, val, cls] of cards) {
      const c = mk("div", `kpi ${cls}`);
      c.appendChild(mk("div", "val", val));
      c.appendChild(mk("div", "lbl", label));
      grid.appendChild(c);
    }
    const sevColors = { critical: "#ef4444", high: "#f97316", medium: "#eab308", low: "#3b82f6", info: "#64748b" };
    renderBars(el("sev-bars"), kpi.by_severity, (k) => sevColors[k] || "#38bdf8");
    renderBars(el("cat-bars"), dash.by_category, () => "#0ea5e9");
    const vBox = el("vlan-summary"); clear(vBox);
    const txt = Object.entries(dash.by_vlan).map(([v, n]) => `VLAN ${v}: ${n}`).join("  •  ");
    vBox.appendChild(mk("p", "", txt || "No VLAN tags assigned."));
    vBox.appendChild(mk("p", "muted small", `Exposed Mgmt Assets: ${kpi.exposed_mgmt_assets} | Shadow Alerts: ${kpi.shadow_alerts} | Overdue Open: ${dash.remediation.overdue}`));
    el("intel-box").textContent = JSON.stringify(dash.intel, null, 2);
  }

  function renderAssets() {
    const q = el("asset-search").value.trim().toLowerCase();
    const filtered = state.assets.filter((a) =>
      `${a.ip} ${a.hostname} ${a.vendor} ${a.model} ${a.device_category} ${a.vlan} ${a.zone}`.toLowerCase().includes(q)
    );
    renderTable(
      el("assets-table"),
      ["IP", "Hostname", "Category", "Vendor / Model", "Firmware", "VLAN / Zone", "Risk"],
      filtered.map((a) => [
        a.ip,
        a.hostname || "—",
        `${a.device_category} (${Math.round(a.classification_confidence * 100)}%)`,
        `${a.vendor} ${a.model}`.trim() || "—",
        a.firmware_version || "—",
        `${a.vlan || "—"} / ${a.zone}`,
        mk("span", `pill ${a.risk_rating}`, `${a.risk_score} ${a.risk_rating}`),
      ])
    );
  }

  function renderFindings() {
    const sev = el("sev-filter").value.toLowerCase();
    const q = el("finding-search").value.trim().toLowerCase();
    const filtered = state.findings.filter((f) => {
      if (sev && f.severity !== sev) return false;
      return `${f.finding_id} ${f.title} ${f.cve_id} ${f.ip} ${f.rule_id}`.toLowerCase().includes(q);
    });
    renderTable(
      el("findings-table"),
      ["ID", "Severity", "Title", "Asset", "Risk", "Confidence", "Status"],
      filtered.map((f) => [
        f.finding_id,
        mk("span", `pill ${f.severity}`, f.severity),
        f.title,
        f.port ? `${f.ip}:${f.port}` : f.ip,
        f.risk_score,
        f.confidence_tier,
        f.status,
      ])
    );
  }

  function renderTopology() {
    const svg = el("topology-svg"); clear(svg);
    const { nodes, edges } = state.topology;
    if (!nodes.length) return;
    const zones = [...new Set(nodes.map((n) => n.zone))];
    const colW = Math.max(120, Math.floor(880 / Math.max(1, zones.length)));
    const coords = {};
    const riskColors = { critical: "#ef4444", high: "#f97316", medium: "#eab308", low: "#3b82f6", info: "#10b981" };

    zones.forEach((zone, zIdx) => {
      const x = 20 + zIdx * colW;
      svg.appendChild(svgEl("rect", { x, y: 20, width: colW - 14, height: 460, rx: 10, fill: "#0f1a2e", stroke: "#223452" }));
      const lbl = svgEl("text", { x: x + (colW - 14) / 2, y: 42, "text-anchor": "middle", fill: "#7dd3fc", "font-size": 11, "font-weight": 700 });
      lbl.textContent = zone.toUpperCase();
      svg.appendChild(lbl);
      const zNodes = nodes.filter((n) => n.zone === zone);
      zNodes.forEach((n, i) => {
        const cx = x + (colW - 14) / 2;
        const cy = 84 + i * Math.min(72, Math.floor(370 / Math.max(1, zNodes.length)));
        coords[n.id] = { cx, cy };
      });
    });

    edges.forEach((e) => {
      const a = coords[e.src]; const b = coords[e.dst];
      if (!a || !b) return;
      svg.appendChild(svgEl("path", {
        d: `M ${a.cx} ${a.cy} Q ${(a.cx + b.cx) / 2} ${Math.min(a.cy, b.cy) - 24} ${b.cx} ${b.cy}`,
        stroke: e.severity === "critical" ? "#ef4444" : "#f97316",
        "stroke-width": 1.6, "stroke-dasharray": "5 4", fill: "none", opacity: 0.85
      }));
    });

    nodes.forEach((n) => {
      const p = coords[n.id]; if (!p) return;
      const g = svgEl("g", { style: "cursor:pointer" });
      g.appendChild(svgEl("circle", { cx: p.cx, cy: p.cy, r: 15, fill: "#0b1220", stroke: riskColors[n.risk_rating] || "#38bdf8", "stroke-width": 2.5 }));
      const txt = svgEl("text", { x: p.cx, y: p.cy + 27, "text-anchor": "middle", fill: "#e2e8f0", "font-size": 10 });
      txt.textContent = n.label.slice(0, 16);
      g.appendChild(txt);
      g.addEventListener("click", () => {
        const box = el("node-inspector"); clear(box);
        box.appendChild(mk("h4", "", n.label));
        box.appendChild(mk("p", "", `IP: ${n.ip}`));
        box.appendChild(mk("p", "", `Category: ${n.category}`));
        box.appendChild(mk("p", "", `VLAN: ${n.vlan} (${n.zone})`));
        box.appendChild(mk("p", "", `Risk: ${n.risk_score} (${n.risk_rating})`));
        if (n.ot_protected) box.appendChild(mk("span", "pill ok", "OT Passive Protected"));
        const related = state.findings.filter((f) => f.asset_id === n.id);
        box.appendChild(mk("p", "muted small", `Open Findings: ${related.length}`));
        related.slice(0, 5).forEach((rf) => box.appendChild(mk("div", "small", `• [${rf.severity}] ${rf.title}`)));
      });
      svg.appendChild(g);
    });
  }

  function renderSegAndPaths(seg, paths, skipped) {
    renderTable(
      el("seg-table"),
      ["Violation", "Severity", "Source", "Destination", "Rule"],
      (seg.violations || []).map((v) => [
        v.violation_id,
        mk("span", `pill ${v.severity}`, v.severity),
        `${v.src_ip} (${v.src_zone})`,
        `${v.dst_ip}:${v.dst_port} (${v.dst_zone})`,
        v.rule_id,
      ])
    );
    el("acl-block").textContent = (seg.recommended_acls || []).join("\n") || "No ACL changes recommended.";

    const pl = el("paths-list"); clear(pl);
    if (!paths.length) pl.appendChild(mk("p", "muted small", "No correlated attack paths."));
    paths.forEach((p) => {
      const card = mk("div", "path-card");
      card.appendChild(mk("strong", "", `${p.path_id} — ${p.title} [${p.status}] (Risk ${p.risk_score})`));
      const ul = mk("ul");
      (p.steps || []).forEach((s) => ul.appendChild(mk("li", "", s)));
      card.appendChild(ul);
      card.appendChild(mk("div", "muted small", `Priority: ${p.remediation_priority}`));
      pl.appendChild(card);
    });

    renderTable(
      el("skipped-table"),
      ["IP", "Check ID", "Skip Reason", "Detail"],
      (skipped || []).map((s) => [s.ip, s.check_id, s.skip_reason, s.detail])
    );
  }

  async function loadEngagement(eid) {
    if (!eid) return;
    state.engagementId = eid;
    const [dash, assets, findings, seg, paths, topo, skipped, health] = await Promise.all([
      api(`/api/engagements/${eid}/dashboard`),
      api(`/api/engagements/${eid}/assets`),
      api(`/api/engagements/${eid}/findings`),
      api(`/api/engagements/${eid}/segmentation`),
      api(`/api/engagements/${eid}/attack-paths`),
      api(`/api/engagements/${eid}/topology`),
      api(`/api/engagements/${eid}/skipped-checks`),
      api("/api/health"),
    ]);
    state.assets = assets; state.findings = findings; state.topology = topo;
    renderOverview(dash); renderAssets(); renderFindings(); renderTopology(); renderSegAndPaths(seg, paths, skipped);
    el("health-box").textContent = JSON.stringify(health, null, 2);
    el("health-pill").textContent = health.audit_chain_intact ? "Audit Intact" : "Audit Alert";
  }

  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
      btn.classList.add("active");
      el(`tab-${btn.dataset.tab}`).classList.add("active");
    });
  });
  el("engagement-select").addEventListener("change", (e) => loadEngagement(e.target.value));
  el("refresh-btn").addEventListener("click", () => loadEngagement(state.engagementId));
  el("asset-search").addEventListener("input", renderAssets);
  el("finding-search").addEventListener("input", renderFindings);
  el("sev-filter").addEventListener("change", renderFindings);

  (async () => {
    const list = await api("/api/engagements");
    const sel = el("engagement-select"); clear(sel);
    list.forEach((e) => {
      const opt = mk("option", "", `${e.engagement_id} — ${e.client_name}`);
      opt.value = e.engagement_id;
      sel.appendChild(opt);
    });
    if (list.length) await loadEngagement(list[0].engagement_id);
  })().catch((err) => { el("page-subtitle").textContent = `Load error: ${err.message}`; });
})();
