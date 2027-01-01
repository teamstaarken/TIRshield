"use strict";

(() => {
  const state = {
    engagements: [],
    currentEngId: null,
    currentData: null,
    catalog: [],
    phases: {},
    enginesHealth: [],
    selectedEngines: new Set(),
    activeEngineId: null,
    formValues: {},
    uploadedArtifactIds: new Set(),
    pathStatus: {},
    workflowPlan: null,
    severityFilter: "ALL",
    engineFilter: "ALL",
    expandedJobIds: new Set(),
    expandedFindingIds: new Set(),
    activeStreams: new Map(),
  };

  const $ = (id) => document.getElementById(id);

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function showToast(msg, ms = 3200) {
    const t = $("toast");
    t.textContent = msg;
    t.classList.remove("hidden");
    clearTimeout(t._timer);
    t._timer = setTimeout(() => t.classList.add("hidden"), ms);
  }

  async function api(url, opts = {}) {
    const res = await fetch(url, opts);
    if (!res.ok) {
      let detail = `HTTP ${res.status}`;
      try {
        const body = await res.json();
        if (body.detail) detail = body.detail;
      } catch (_) {}
      throw new Error(detail);
    }
    return res.json();
  }

  function formatIst(raw) {
    if (!raw) return "";
    try {
      const dt = new Date(raw);
      if (isNaN(dt.getTime())) return String(raw);
      return dt.toLocaleString("en-IN", { timeZone: "Asia/Kolkata", hour12: false }) + " IST";
    } catch (_) {
      return String(raw);
    }
  }

  function renderSafeMarkdown(container, text) {
    container.innerHTML = "";
    const lines = String(text || "").split(/\r?\n/);
    let listEl = null;

    const appendInline = (parent, raw) => {
      const tokenRe = /(\*\*[^*]+\*\*|`[^`]+`)/g;
      let last = 0;
      let m;
      while ((m = tokenRe.exec(raw)) !== null) {
        if (m.index > last) parent.appendChild(document.createTextNode(raw.slice(last, m.index)));
        const tok = m[0];
        if (tok.startsWith("**")) {
          parent.appendChild(el("strong", "", tok.slice(2, -2)));
        } else {
          parent.appendChild(el("code", "", tok.slice(1, -1)));
        }
        last = tokenRe.lastIndex;
      }
      if (last < raw.length) parent.appendChild(document.createTextNode(raw.slice(last)));
    };

    for (const raw of lines) {
      const line = raw.trim();
      if (!line) { listEl = null; continue; }
      if (line.startsWith("### ") || line.startsWith("## ") || line.startsWith("# ")) {
        listEl = null;
        container.appendChild(el("h4", "", line.replace(/^#{1,3}\s+/, "")));
      } else if (/^([-*]|\d+\.)\s+/.test(line)) {
        if (!listEl) { listEl = el("ul"); container.appendChild(listEl); }
        const li = el("li");
        appendInline(li, line.replace(/^([-*]|\d+\.)\s+/, ""));
        listEl.appendChild(li);
      } else {
        listEl = null;
        const p = el("p");
        appendInline(p, line);
        container.appendChild(p);
      }
    }
  }

  function initDefaultsForTool(tool) {
    if (!state.formValues[tool.engine_id]) {
      state.formValues[tool.engine_id] = {};
    }
    const vals = state.formValues[tool.engine_id];
    for (const f of tool.fields || []) {
      if (vals[f.key] === undefined && f.default !== undefined) {
        vals[f.key] = f.default;
      }
    }
  }

  // --- Bootstrap ---
  async function init() {
    bindEvents();
    const savedTheme = localStorage.getItem("tirshield_theme");
    if (savedTheme) document.documentElement.dataset.theme = savedTheme;
    try {
      await Promise.all([loadCatalog(), loadHealth(), loadOllamaModels(), loadEngagements()]);
      if (state.engagements.length > 0) {
        await selectEngagement(state.engagements[0].id);
      } else {
        $("currentEngTitle").textContent = "No engagements yet";
      }
    } catch (err) {
      $("currentEngTitle").textContent = "Workspace load error";
      showToast(`Startup error: ${err.message}`, 6000);
    }
    renderToolGrid();
    updateWorkflowBar();
  }

  async function loadCatalog() {
    try {
      const data = await api("/api/tools/catalog");
      state.catalog = data.tools || [];
      state.phases = data.phases || {};
      state.enginesHealth = state.catalog.map((t) => t.health).filter(Boolean);
      for (const tool of state.catalog) initDefaultsForTool(tool);
      $("healthLabel").textContent = `${data.ready_count}/${data.total_count} Engines Ready`;
      $("healthDot").className = data.ready_count === data.total_count ? "dot ok" : "dot warn";
      renderHealthDrawer();
      renderToolGrid();
    } catch (err) {
      showToast(`Catalog load failed: ${err.message}`);
    }
  }

  async function loadHealth() {
    try {
      const h = await api("/api/health");
      const okText = h.audit_chain_valid ? `Audit chain verified (${h.audit_entries} entries)` : "Audit chain warning!";
      $("auditStatus").textContent = `${h.app} v${h.version} · ${okText}`;
    } catch (_) {
      $("auditStatus").textContent = "Unable to verify backend health";
    }
  }

  async function loadOllamaModels() {
    try {
      const data = await api("/api/ollama/models");
      const dl = $("ollamaModelsList");
      dl.innerHTML = "";
      for (const m of data.models || []) {
        const opt = document.createElement("option");
        opt.value = m;
        dl.appendChild(opt);
      }
    } catch (_) {}
  }

  function renderHealthDrawer() {
    const body = $("healthBody");
    body.innerHTML = "";
    for (const eng of state.enginesHealth) {
      const card = el("div", "eng-health-card");
      const top = el("div", "eng-health-top");
      top.appendChild(el("span", "eng-health-name", eng.display_name));
      top.appendChild(el("span", `status-tag ${eng.status}`, eng.status.replace("_", " ")));
      card.appendChild(top);
      card.appendChild(el("div", "eng-health-meta", `${eng.category} · mode: ${eng.execution_mode} · worker: ${eng.worker_mode}`));
      card.appendChild(el("div", "eng-health-meta", eng.details));
      if (eng.service_url) card.appendChild(el("div", "eng-health-meta", `Endpoint: ${eng.service_url}`));
      if (eng.remediation) card.appendChild(el("div", "eng-health-fix", eng.remediation));
      body.appendChild(card);
    }
  }

  async function loadEngagements() {
    state.engagements = await api("/api/engagements");
    const list = $("engagementList");
    list.innerHTML = "";
    for (const e of state.engagements) {
      const row = el("div", `eng-item-row ${e.id === state.currentEngId ? "active" : ""}`);
      const btn = el("button", "eng-item");
      btn.type = "button";
      const main = el("div", "eng-item-main");
      main.appendChild(el("div", "eng-item-title", e.name));
      main.appendChild(el("div", "eng-item-client", e.client));
      btn.appendChild(main);
      btn.appendChild(el("span", "count-badge", String(e.finding_count || 0)));
      btn.addEventListener("click", () => selectEngagement(e.id));

      const delBtn = el("button", "eng-del-btn", "×");
      delBtn.type = "button";
      delBtn.title = `Delete engagement ${e.id}`;
      delBtn.setAttribute("aria-label", `Delete engagement ${e.name}`);
      delBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        deleteEngagement(e);
      });

      row.appendChild(btn);
      row.appendChild(delBtn);
      list.appendChild(row);
    }
  }

  async function deleteEngagement(eng) {
    const ok = window.confirm(
      `Delete engagement "${eng.name}" (${eng.client} · ${eng.id})?\n\n` +
      `This permanently deletes its runs, jobs, findings, uploaded artifacts, and the matching engagements\\${eng.id}\\ folder on disk.`
    );
    if (!ok) return;
    try {
      const res = await api(`/api/engagements/${encodeURIComponent(eng.id)}?delete_files=true`, { method: "DELETE" });
      if (state.currentEngId === eng.id) {
        for (const es of state.activeStreams.values()) {
          try { es.close(); } catch (_) {}
        }
        state.activeStreams.clear();
        state.currentEngId = null;
        state.currentData = null;
        $("runsContainer").innerHTML = "";
        $("findingsSection").innerHTML = "";
        $("findingsSection").classList.add("hidden");
        $("currentEngTitle").textContent = "No engagements yet";
        $("currentEngMeta").textContent = "";
      }
      await loadEngagements();
      if (!state.currentEngId && state.engagements.length > 0) {
        await selectEngagement(state.engagements[0].id);
      }
      await loadHealth();
      const suffix = res.files_deleted ? "database & folder removed" : "database removed";
      showToast(`Deleted "${eng.name}" (${suffix}).`);
    } catch (err) {
      showToast(`Delete failed: ${err.message}`, 5000);
    }
  }

  function resetFormState() {
    state.selectedEngines.clear();
    state.activeEngineId = null;
    state.formValues = {};
    state.uploadedArtifactIds.clear();
    state.pathStatus = {};
    state.workflowPlan = null;
    for (const tool of state.catalog) initDefaultsForTool(tool);
    $("chkOffline").checked = true;
    $("chkAuth").checked = false;
    $("chkLlm").checked = true;
    updateModeBadge();
    renderToolGrid();
    renderConfigPanel();
    updateWorkflowBar();
  }

  async function selectEngagement(id, opts = {}) {
    const switching = state.currentEngId && state.currentEngId !== id;
    if (switching && !opts.preserveForm) {
      resetFormState();
    }
    state.currentEngId = id;
    state.currentData = await api(`/api/engagements/${id}`);
    const eng = state.currentData.engagement;
    $("currentEngTitle").textContent = eng.name;
    $("currentEngMeta").textContent = `${eng.client} · ${eng.id}`;
    $("chkOffline").checked = Boolean(eng.offline_mode);
    $("chkAuth").checked = Boolean(eng.authorized);
    updateModeBadge();
    renderRunsAndFindings();
    await loadEngagements();
    for (const r of state.currentData.runs || []) {
      if (r.status === "queued" || r.status === "running") attachRunStream(r.id);
    }
  }

  function updateModeBadge() {
    const badge = $("modeBadge");
    if ($("chkOffline").checked) {
      badge.textContent = "Offline · IST";
      badge.classList.remove("online");
    } else {
      badge.textContent = "Online · IST";
      badge.classList.add("online");
    }
  }

  // --- 11 Clickable Tool Cards ---
  function renderToolGrid() {
    const grid = $("toolGrid");
    grid.innerHTML = "";
    for (const tool of state.catalog) {
      const isSelected = state.selectedEngines.has(tool.engine_id);
      const isActive = state.activeEngineId === tool.engine_id;
      const health = tool.health || {};
      const card = el("div", `tool-card${isSelected ? " selected" : ""}${isActive ? " active" : ""}`);
      card.setAttribute("role", "button");
      card.tabIndex = 0;

      const top = el("div", "tool-card-top");
      const left = el("div");
      left.style.display = "flex";
      left.style.alignItems = "center";
      left.style.gap = "6px";
      left.appendChild(el("span", "tool-badge", tool.badge));
      left.appendChild(el("span", "phase-tag", `P${tool.phase}`));
      top.appendChild(left);

      const chk = el("span", "tool-check", "✓");
      chk.title = isSelected ? "Remove from workflow" : "Add to workflow";
      chk.addEventListener("click", (ev) => {
        ev.stopPropagation();
        if (state.selectedEngines.has(tool.engine_id)) {
          state.selectedEngines.delete(tool.engine_id);
          if (state.activeEngineId === tool.engine_id) state.activeEngineId = null;
        } else {
          state.selectedEngines.add(tool.engine_id);
          state.activeEngineId = tool.engine_id;
        }
        renderToolGrid();
        renderConfigPanel();
        updateWorkflowBar();
      });
      top.appendChild(chk);
      card.appendChild(top);

      card.appendChild(el("div", "tool-name", tool.name));
      card.appendChild(el("div", "tool-sub", tool.subtitle));

      const foot = el("div", "tool-foot");
      const hchip = el("span", "health-chip");
      hchip.appendChild(el("span", `dot ${health.status || "missing_venv"}`));
      hchip.appendChild(document.createTextNode((health.status || "unknown").replace("_", " ")));
      foot.appendChild(hchip);
      foot.appendChild(el("span", "muted", isActive ? "Editing" : "Click to set up"));
      card.appendChild(foot);

      const openCard = () => {
        state.selectedEngines.add(tool.engine_id);
        state.activeEngineId = tool.engine_id;
        renderToolGrid();
        renderConfigPanel();
        updateWorkflowBar();
        $("configPanel").scrollIntoView({ behavior: "smooth", block: "nearest" });
      };
      card.addEventListener("click", openCard);
      card.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openCard(); } });
      grid.appendChild(card);
    }
    $("selectedCounter").textContent = `${state.selectedEngines.size} selected`;
  }

  // --- Dynamic Card Configuration Panel ---
  function renderConfigPanel() {
    const panel = $("configPanel");
    const tool = state.catalog.find((t) => t.engine_id === state.activeEngineId);
    if (!tool) {
      panel.classList.add("hidden");
      panel.innerHTML = "";
      return;
    }
    initDefaultsForTool(tool);
    const vals = state.formValues[tool.engine_id];
    const health = tool.health || {};

    panel.classList.remove("hidden");
    panel.innerHTML = "";

    const head = el("div", "config-head");
    const titleWrap = el("div");
    const titleRow = el("div", "config-title");
    titleRow.appendChild(el("span", "tool-badge", tool.badge));
    titleRow.appendChild(el("h3", "", `${tool.name} — ${tool.subtitle}`));
    titleRow.appendChild(el("span", "phase-tag", `Phase ${tool.phase}`));
    titleWrap.appendChild(titleRow);
    titleWrap.appendChild(el("p", "config-desc", tool.description));
    head.appendChild(titleWrap);

    const actions = el("div", "config-actions");
    const btnResetCard = el("button", "btn-mini", "Reset Card");
    btnResetCard.type = "button";
    btnResetCard.addEventListener("click", () => {
      state.formValues[tool.engine_id] = {};
      initDefaultsForTool(tool);
      Object.keys(state.pathStatus).forEach((k) => { if (k.startsWith(`${tool.engine_id}:`)) delete state.pathStatus[k]; });
      renderConfigPanel();
      showToast(`Cleared inputs for ${tool.name}`);
    });
    const btnRemove = el("button", "btn-mini", "Remove");
    btnRemove.type = "button";
    btnRemove.addEventListener("click", () => {
      state.selectedEngines.delete(tool.engine_id);
      state.activeEngineId = null;
      renderToolGrid();
      renderConfigPanel();
      updateWorkflowBar();
    });
    const btnClose = el("button", "icon-btn", "✕");
    btnClose.type = "button";
    btnClose.addEventListener("click", () => {
      state.activeEngineId = null;
      renderToolGrid();
      renderConfigPanel();
    });
    actions.appendChild(btnResetCard);
    actions.appendChild(btnRemove);
    actions.appendChild(btnClose);
    head.appendChild(actions);
    panel.appendChild(head);

    if (health.status && !["ready", "remote_ready"].includes(health.status)) {
      panel.appendChild(el("div", "health-alert", `${health.status.replace("_", " ").toUpperCase()}: ${health.details} ${health.remediation || ""}`.trim()));
    }

    const grid = el("div", "form-grid");
    for (const f of tool.fields || []) {
      const wrap = el("div", `field${f.type === "textarea" ? " full" : ""}`);
      if (f.type === "checkbox") {
        const lbl = el("label", "check-line");
        const chk = document.createElement("input");
        chk.type = "checkbox";
        chk.checked = Boolean(vals[f.key]);
        chk.addEventListener("change", () => { vals[f.key] = chk.checked; });
        lbl.appendChild(chk);
        lbl.appendChild(el("span", "", f.label));
        wrap.appendChild(lbl);
        grid.appendChild(wrap);
        continue;
      }

      const lbl = el("label", "field-label", f.label);
      if (f.required) lbl.appendChild(el("span", "req-star", "*"));
      wrap.appendChild(lbl);

      if (f.type === "select") {
        const sel = document.createElement("select");
        for (const opt of f.options || []) sel.appendChild(new Option(opt.label, opt.value));
        sel.value = vals[f.key] ?? f.default ?? "";
        sel.addEventListener("change", () => { vals[f.key] = sel.value; });
        wrap.appendChild(sel);
      } else if (f.type === "textarea") {
        const ta = document.createElement("textarea");
        ta.placeholder = f.placeholder || "";
        ta.value = vals[f.key] || "";
        ta.addEventListener("input", () => { vals[f.key] = ta.value; });
        wrap.appendChild(ta);
      } else if (["file_path", "dir_path", "file_or_dir"].includes(f.type)) {
        const row = el("div", "path-row");
        const inp = document.createElement("input");
        inp.type = "text";
        inp.placeholder = f.placeholder || "Local file/folder path";
        inp.value = vals[f.key] || "";
        const statusKey = `${tool.engine_id}:${f.key}`;
        const statusDiv = el("div", "path-status", "");
        const paintStatus = () => {
          const st = state.pathStatus[statusKey];
          statusDiv.className = st ? `path-status ${st.ok ? "ok" : "err"}` : "path-status";
          statusDiv.textContent = st ? st.text : "";
        };
        paintStatus();
        inp.addEventListener("input", () => {
          vals[f.key] = inp.value;
          delete state.pathStatus[statusKey];
          paintStatus();
        });
        row.appendChild(inp);

        const btnCheck = el("button", "btn-mini", "Check");
        btnCheck.type = "button";
        btnCheck.addEventListener("click", async () => {
          const raw = inp.value.trim();
          if (!raw) { state.pathStatus[statusKey] = { ok: false, text: "Enter a path first." }; return paintStatus(); }
          try {
            const res = await api("/api/validate-path", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ path: raw, expect: f.type === "dir_path" ? "dir" : (f.type === "file_path" ? "file" : "any") }),
            });
            if (res.exists && res.valid !== false) {
              inp.value = res.path;
              vals[f.key] = res.path;
              const info = res.kind === "dir" ? `Directory verified: ${res.path}` : `File verified (${Math.round((res.size_bytes || 0) / 1024)} KB) · SHA256 ${(res.sha256 || "").slice(0, 12)}...`;
              state.pathStatus[statusKey] = { ok: true, text: `✓ ${info}` };
            } else {
              state.pathStatus[statusKey] = { ok: false, text: `⚠ ${res.message || "Path not found."}` };
            }
          } catch (err) {
            state.pathStatus[statusKey] = { ok: false, text: `⚠ ${err.message}` };
          }
          paintStatus();
        });
        row.appendChild(btnCheck);

        const fileInp = document.createElement("input");
        fileInp.type = "file";
        fileInp.hidden = true;
        if (f.accept) fileInp.accept = f.accept;
        fileInp.addEventListener("change", async () => {
          const file = fileInp.files && fileInp.files[0];
          fileInp.value = "";
          if (!file || !state.currentEngId) return;
          const fd = new FormData();
          fd.append("file", file);
          try {
            const art = await api(`/api/engagements/${state.currentEngId}/artifacts`, { method: "POST", body: fd });
            inp.value = art.stored_path;
            vals[f.key] = art.stored_path;
            state.uploadedArtifactIds.add(art.id);
            state.pathStatus[statusKey] = { ok: true, text: `✓ Uploaded → ${art.stored_path} (${Math.round(art.size_bytes / 1024)} KB)` };
            paintStatus();
            showToast(`Uploaded ${art.original_name} — local path filled.`);
          } catch (err) {
            showToast(`Upload failed: ${err.message}`);
          }
        });
        const btnUpload = el("button", "btn-mini", "Upload");
        btnUpload.type = "button";
        btnUpload.addEventListener("click", () => fileInp.click());
        row.appendChild(btnUpload);
        row.appendChild(fileInp);

        wrap.appendChild(row);
        wrap.appendChild(statusDiv);
      } else {
        const inp = document.createElement("input");
        inp.type = f.type === "password" ? "password" : "text";
        inp.placeholder = f.placeholder || "";
        inp.value = vals[f.key] || "";
        if (tool.engine_id === "staarken_ai" && f.key === "model") inp.setAttribute("list", "ollamaModelsList");
        inp.addEventListener("input", () => { vals[f.key] = inp.value; });
        wrap.appendChild(inp);
      }

      if (f.help) wrap.appendChild(el("span", "field-help", f.help));
      grid.appendChild(wrap);
    }
    panel.appendChild(grid);
  }

  // --- Synchronized Workflow Preview ---
  async function updateWorkflowBar() {
    const strip = $("workflowPhases");
    const handoffs = $("workflowHandoffs");
    const selected = Array.from(state.selectedEngines);
    strip.innerHTML = "";
    handoffs.classList.add("hidden");
    $("btnStart").disabled = selected.length === 0;

    if (!selected.length) {
      strip.appendChild(el("span", "muted", "Click one or more tool cards above to build a synchronized execution plan."));
      return;
    }

    try {
      const plan = await api("/api/workflow/plan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          engine_ids: selected,
          include_llm_synthesis: $("chkLlm").checked,
          offline_mode: $("chkOffline").checked,
        }),
      });
      state.workflowPlan = plan;
      (plan.phases || []).forEach((ph, idx) => {
        if (idx > 0) strip.appendChild(el("span", "wf-arrow", "→"));
        const label = `${ph.short}: ${(ph.engines || []).map((e) => e.name).join(", ")}`;
        strip.appendChild(el("span", `wf-pill${ph.phase === 4 ? " llm" : ""}`, label));
      });
      if ((plan.handoffs || []).length) {
        handoffs.textContent = "Data hand-offs: " + plan.handoffs.map((h) => `${h.from} → ${h.to} (${h.description})`).join(" | ");
        handoffs.classList.remove("hidden");
      }
    } catch (_) {
      strip.appendChild(el("span", "muted", selected.join(", ")));
    }
  }

  function validateSelectedInputs() {
    for (const eid of state.selectedEngines) {
      const tool = state.catalog.find((t) => t.engine_id === eid);
      if (!tool) continue;
      const vals = state.formValues[eid] || {};
      const groups = {};
      for (const f of tool.fields || []) {
        if (f.required && !String(vals[f.key] || "").trim()) {
          // Allow TIRweb to inherit domain from SIIG if SIIG is selected with a domain
          if (eid === "tirweb" && f.key === "target" && state.selectedEngines.has("siig") && String((state.formValues.siig || {}).domain || "").trim()) {
            continue;
          }
          // Allow TIRweb to inherit source_path from TIRscr
          state.activeEngineId = eid;
          renderToolGrid();
          renderConfigPanel();
          return `${tool.name}: Please fill in '${f.label}'.`;
        }
        if (f.required_group) {
          groups[f.required_group] = groups[f.required_group] || Boolean(String(vals[f.key] || "").trim());
        }
      }
      for (const [, ok] of Object.entries(groups)) {
        if (!ok) {
          state.activeEngineId = eid;
          renderToolGrid();
          renderConfigPanel();
          return `${tool.name}: Enter at least one target identifier (e.g. Domain, Email, Phone, Company, CIN, or GSTIN).`;
        }
      }
    }
    return null;
  }

  async function startWorkflow() {
    if (!state.currentEngId || !state.selectedEngines.size) return;
    const err = validateSelectedInputs();
    if (err) return showToast(err, 4500);

    const engineIds = Array.from(state.selectedEngines);
    const engineParams = {};
    for (const eid of engineIds) engineParams[eid] = Object.assign({}, state.formValues[eid] || {});
    if ($("chkLlm").checked && state.formValues.staarken_ai) {
      engineParams.staarken_ai = Object.assign({}, state.formValues.staarken_ai);
    }

    $("btnStart").disabled = true;
    try {
      const run = await api(`/api/engagements/${state.currentEngId}/runs`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          prompt: "",
          artifact_ids: Array.from(state.uploadedArtifactIds),
          engine_ids: engineIds,
          include_llm_synthesis: $("chkLlm").checked,
          offline_mode: $("chkOffline").checked,
          authorized: $("chkAuth").checked,
          engine_params: engineParams,
        }),
      });
      // Wipe any password field from browser memory immediately after dispatch
      if (state.formValues.tirdb) delete state.formValues.tirdb.password;
      if (state.activeEngineId === "tirdb") renderConfigPanel();
      showToast(`Started ${run.id} — synchronized workflow running.`);
      await selectEngagement(state.currentEngId, { preserveForm: true });
      attachRunStream(run.id);
    } catch (e) {
      showToast(`Failed to start: ${e.message}`, 4500);
    } finally {
      $("btnStart").disabled = state.selectedEngines.size === 0;
    }
  }

  function resetAll() {
    resetFormState();
    showToast("Cleared all selected tools and inputs.");
  }

  // --- Runs, Live SSE & Findings ---
  function renderRunsAndFindings() {
    const data = state.currentData;
    const runs = (data && data.runs) || [];
    const findings = (data && data.findings) || [];
    const runsEl = $("runsContainer");
    runsEl.innerHTML = "";

    for (const run of runs) {
      const card = el("article", "run-card");
      const head = el("div", "run-head");
      head.appendChild(el("div", "run-title", `${run.prompt || "Assessment Run"}`));
      const meta = el("div", "run-meta");
      meta.appendChild(el("span", "", `${run.id} · ${run.status.toUpperCase()} · ${formatIst(run.created_at)}`));
      if (run.status === "running" || run.status === "queued") {
        const cancelBtn = el("button", "triage-btn", "Cancel");
        cancelBtn.type = "button";
        cancelBtn.addEventListener("click", () => api(`/api/runs/${run.id}/cancel`, { method: "POST" }).catch((e) => showToast(e.message)));
        meta.appendChild(cancelBtn);
      } else {
        const bHtml = el("button", "triage-btn", "View HTML");
        bHtml.type = "button";
        bHtml.addEventListener("click", () => openReport("html", true));
        const bPdf = el("button", "triage-btn", "Download PDF");
        bPdf.type = "button";
        bPdf.addEventListener("click", () => openReport("pdf", false));
        meta.appendChild(bHtml);
        meta.appendChild(bPdf);
      }
      head.appendChild(meta);
      card.appendChild(head);

      const jobsRow = el("div", "jobs-row");
      const detailWrap = el("div");
      const sortedJobs = (run.jobs || []).slice().sort((a, b) => (a.phase || 3) - (b.phase || 3) || a.engine_id.localeCompare(b.engine_id));
      for (const job of sortedJobs) {
        const countText = job.finding_count ? ` (${job.finding_count})` : "";
        const chip = el("button", `job-chip status-${job.status}`, `P${job.phase || 3} · ${job.display_name.split(" (")[0]} · ${job.status}${countText}`);
        chip.type = "button";
        chip.addEventListener("click", () => {
          if (state.expandedJobIds.has(job.id)) state.expandedJobIds.delete(job.id);
          else state.expandedJobIds.add(job.id);
          renderRunsAndFindings();
        });
        jobsRow.appendChild(chip);

        if (state.expandedJobIds.has(job.id)) {
          const lines = [
            `Engine: ${job.display_name} (${job.engine_id}) | ${job.phase_label || "Phase " + (job.phase || 3)} | Worker: ${job.worker_node} | ${job.duration_ms}ms`,
            job.command_preview ? `Command: ${job.command_preview}` : "",
            job.error_message ? `Notice: ${job.error_message}` : "",
            job.stdout_tail ? `\n--- Output ---\n${job.stdout_tail}` : "",
            job.stderr_tail ? `\n--- Diagnostics ---\n${job.stderr_tail}` : "",
          ].filter(Boolean);
          const box = el("div", "job-detail", lines.join("\n"));
          if (Array.isArray(job.report_paths) && job.report_paths.length) {
            const dlRow = el("div", "jobs-row");
            dlRow.style.marginTop = "8px";
            job.report_paths.forEach((rp, idx) => {
              const name = String(rp).split(/[\\/]/).pop() || `report_${idx}`;
              const isView = name.toLowerCase().endsWith(".html") || name.toLowerCase().endsWith(".pdf");
              const btn = el("button", "triage-btn", name);
              btn.type = "button";
              btn.addEventListener("click", () => {
                window.open(`/api/runs/${run.id}/jobs/${job.id}/report/${idx}?inline=${isView ? "true" : "false"}`, "_blank");
              });
              dlRow.appendChild(btn);
            });
            box.appendChild(dlRow);
          }
          detailWrap.appendChild(box);
        }
      }
      card.appendChild(jobsRow);
      if (detailWrap.childNodes.length) card.appendChild(detailWrap);

      if (run.ai_summary) {
        const ai = el("div", "ai-summary");
        ai.appendChild(el("div", "ai-summary-head", `LLM Report Narrative & Correlation · ${run.ai_provider || "local"}`));
        const prose = el("div");
        renderSafeMarkdown(prose, run.ai_summary);
        ai.appendChild(prose);
        card.appendChild(ai);
      }
      runsEl.appendChild(card);
    }

    renderFindingsSection(findings);
  }

  function renderFindingsSection(allFindings) {
    const sec = $("findingsSection");
    sec.innerHTML = "";
    if (!allFindings.length) { sec.classList.add("hidden"); return; }
    sec.classList.remove("hidden");

    const toolbar = el("div", "findings-toolbar");
    const pills = el("div", "filter-pills");
    for (const s of ["ALL", "Critical", "High", "Medium", "Low", "Info"]) {
      const count = s === "ALL" ? allFindings.length : allFindings.filter((f) => f.severity === s).length;
      const b = el("button", `filter-pill ${state.severityFilter === s ? "active" : ""}`, `${s} (${count})`);
      b.type = "button";
      b.addEventListener("click", () => { state.severityFilter = s; renderFindingsSection(allFindings); });
      pills.appendChild(b);
    }
    toolbar.appendChild(pills);

    const engSet = Array.from(new Set(allFindings.map((f) => f.engine_id))).sort();
    const sel = el("select", "select-clean");
    sel.appendChild(new Option("All Engines", "ALL"));
    for (const eid of engSet) sel.appendChild(new Option(eid, eid));
    sel.value = state.engineFilter;
    sel.addEventListener("change", () => { state.engineFilter = sel.value; renderFindingsSection(allFindings); });
    toolbar.appendChild(sel);
    sec.appendChild(toolbar);

    const filtered = allFindings.filter((f) =>
      (state.severityFilter === "ALL" || f.severity === state.severityFilter) &&
      (state.engineFilter === "ALL" || f.engine_id === state.engineFilter)
    );

    for (const f of filtered) {
      const card = el("div", "finding-card");
      const top = el("div", "finding-top");
      const left = el("div");
      left.appendChild(el("span", `sev-pill sev-${f.severity}`, f.severity));
      left.appendChild(el("span", "eng-tag", f.engine_id));
      if ((f.occurrence_count || 1) > 1) {
        left.appendChild(el("span", "eng-tag", ` ${f.occurrence_count}x merged`));
      }
      left.appendChild(el("span", "finding-sub", ` ${f.status}`));
      top.appendChild(left);
      top.appendChild(el("span", "finding-sub", f.engine_finding_id || f.uid));
      card.appendChild(top);

      const title = el("div", "finding-title", f.title);
      title.addEventListener("click", () => {
        if (state.expandedFindingIds.has(f.uid)) state.expandedFindingIds.delete(f.uid);
        else state.expandedFindingIds.add(f.uid);
        renderFindingsSection(allFindings);
      });
      card.appendChild(title);

      const metaParts = [f.asset, f.location, (f.cwe_ids || []).join(", ")].filter(Boolean);
      if (metaParts.length) card.appendChild(el("div", "finding-sub", metaParts.join(" · ")));

      if (state.expandedFindingIds.has(f.uid)) {
        if (f.description) card.appendChild(el("div", "finding-sub", f.description));
        if (Array.isArray(f.affected_locations) && f.affected_locations.length > 1) {
          card.appendChild(el("div", "finding-evidence", `Affected Locations (${f.affected_locations.length}):\n- ${f.affected_locations.join("\n- ")}`));
        }
        if (f.evidence) card.appendChild(el("div", "finding-evidence", f.evidence));
        if (f.poc_command || f.poc_expected) {
          const pocLines = [
            f.poc_preconditions ? `Preconditions: ${f.poc_preconditions}` : "",
            f.poc_command ? `Command:\n${f.poc_command}` : "",
            f.poc_expected ? `Expected: ${f.poc_expected}` : "",
            f.poc_observed ? `Observed: ${f.poc_observed}` : "",
          ].filter(Boolean);
          card.appendChild(el("div", "finding-evidence", `Safe Verification PoC:\n${pocLines.join("\n")}`));
        }
        if (f.remediation) card.appendChild(el("div", "finding-sub", `Remediation: ${f.remediation}`));
        if (f.remediation_example) card.appendChild(el("div", "finding-evidence", `Example Fix:\n${f.remediation_example}`));
        if (f.retest_procedure) card.appendChild(el("div", "finding-sub", `Retest: ${f.retest_procedure}`));
        const trow = el("div", "triage-row");
        trow.appendChild(el("span", "finding-sub", "Mark status:"));
        for (const st of ["Confirmed", "Needs Review", "False Positive", "Fixed"]) {
          const tb = el("button", `triage-btn ${f.status === st ? "active" : ""}`, st);
          tb.type = "button";
          tb.addEventListener("click", async () => {
            try {
              const updated = await api(`/api/engagements/${state.currentEngId}/findings/${f.uid}`, {
                method: "PATCH",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ status: st }),
              });
              const idx = allFindings.findIndex((x) => x.uid === f.uid);
              if (idx >= 0) allFindings[idx] = updated;
              renderFindingsSection(allFindings);
              showToast(`Marked as ${st}`);
            } catch (e) { showToast(e.message); }
          });
          trow.appendChild(tb);
        }
        card.appendChild(trow);
      }
      sec.appendChild(card);
    }
  }

  function attachRunStream(runId) {
    if (state.activeStreams.has(runId)) return;
    const es = new EventSource(`/api/runs/${runId}/stream`);
    state.activeStreams.set(runId, es);
    const refresh = async () => {
      if (!state.currentEngId) return;
      state.currentData = await api(`/api/engagements/${state.currentEngId}`);
      renderRunsAndFindings();
      await loadEngagements();
    };
    es.addEventListener("phase_started", () => refresh());
    es.addEventListener("job_updated", () => refresh());
    es.addEventListener("run_completed", async () => {
      es.close();
      state.activeStreams.delete(runId);
      await refresh();
      showToast("Workflow completed — HTML & PDF reports ready.");
    });
    es.onerror = () => {
      es.close();
      state.activeStreams.delete(runId);
    };
  }

  function openReport(fmt, inline) {
    if (!state.currentEngId) return;
    const q = inline ? `&inline=true` : "";
    window.open(`/api/engagements/${state.currentEngId}/report?format=${fmt}${q}`, "_blank");
  }

  function bindEvents() {
    $("btnToggleRail").addEventListener("click", () => $("rail").classList.toggle("collapsed"));
    $("btnTheme").addEventListener("click", () => {
      const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
      document.documentElement.dataset.theme = next;
      localStorage.setItem("tirshield_theme", next);
    });

    $("btnReportHtml").addEventListener("click", () => openReport("html", true));
    $("btnReportPdf").addEventListener("click", () => openReport("pdf", false));
    $("btnExportMore").addEventListener("click", (ev) => {
      ev.stopPropagation();
      $("exportMenu").classList.toggle("hidden");
    });
    document.addEventListener("click", () => $("exportMenu").classList.add("hidden"));
    $("exportMenu").querySelectorAll("button").forEach((btn) => {
      btn.addEventListener("click", () => openReport(btn.dataset.format, false));
    });

    $("btnOpenHealth").addEventListener("click", () => {
      loadCatalog();
      loadHealth();
      $("healthBackdrop").classList.remove("hidden");
      $("healthDrawer").classList.remove("hidden");
    });
    const closeHealth = () => {
      $("healthBackdrop").classList.add("hidden");
      $("healthDrawer").classList.add("hidden");
    };
    $("btnCloseHealth").addEventListener("click", closeHealth);
    $("healthBackdrop").addEventListener("click", closeHealth);

    $("btnNewEngagement").addEventListener("click", () => $("newEngBackdrop").classList.remove("hidden"));
    $("btnCancelEng").addEventListener("click", () => $("newEngBackdrop").classList.add("hidden"));
    $("btnCreateEng").addEventListener("click", async () => {
      const name = $("inpEngName").value.trim();
      if (!name) return showToast("Enter an engagement name.");
      try {
        const created = await api("/api/engagements", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            name,
            client: $("inpEngClient").value.trim() || "Authorized Client",
            auth_reference: $("inpEngAuthRef").value.trim(),
            offline_mode: $("chkOffline").checked,
          }),
        });
        $("inpEngName").value = "";
        $("inpEngClient").value = "";
        $("inpEngAuthRef").value = "";
        $("newEngBackdrop").classList.add("hidden");
        // Always start a newly created engagement with blank tool inputs (never carry over the last tested URL)
        resetFormState();
        await loadEngagements();
        await selectEngagement(created.id);
      } catch (e) { showToast(e.message); }
    });

    $("chkOffline").addEventListener("change", () => { updateModeBadge(); updateWorkflowBar(); });
    $("chkLlm").addEventListener("change", updateWorkflowBar);
    $("btnResetAll").addEventListener("click", resetAll);
    $("btnStart").addEventListener("click", startWorkflow);
  }

  init();
})();
