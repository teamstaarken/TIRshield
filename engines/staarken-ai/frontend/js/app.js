const API_URL = "/api/chat";
const DOCS_URL = "/api/documents";

let activeAbortController = null;
let currentConversationId = null;
let activeWorkspaceId = "baseline";
let selectedUploadFiles = [];
let libraryDocsCache = [];
let statusPollTimer = null;
let lastUserQuery = "";
let activeWorkflowRunId = null;
let watcherRunning = false;

// ==========================================
// 1. Safe Formatting & Markdown Renderer
// ==========================================

function escapeHtml(raw) {
  return String(raw ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatScore(score) {
  const num = Number(score);
  if (!Number.isFinite(num)) return "";
  if (num >= 0 && num <= 1) return `${(num * 100).toFixed(0)}%`;
  return num.toFixed(2);
}

function formatBytes(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

function isSafeHttpUrl(url) {
  try {
    const parsed = new URL(url, window.location.origin);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

function formatInlineMarkdown(rawText, hasCitations) {
  const codeSpans = [];
  let text = escapeHtml(rawText);

  text = text.replace(/`([^`\n]+)`/g, (_m, code) => {
    const idx = codeSpans.length;
    codeSpans.push(`<code class="inline-code">${code}</code>`);
    return `\u0000CODE${idx}\u0000`;
  });

  text = text.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (match, label, href) => {
    const unescapedHref = href.replace(/&amp;/g, "&");
    if (!isSafeHttpUrl(unescapedHref)) return match;
    return `<a href="${escapeHtml(unescapedHref)}" target="_blank" rel="noopener noreferrer">${label}</a>`;
  });

  text = text.replace(/\*\*([^*\n]+)\*\*/g, "<strong>$1</strong>");
  text = text.replace(/\*([^*\n]+)\*/g, "<em>$1</em>");

  if (hasCitations) {
    text = text.replace(/\[SOURCE\s+(\d+)\]/gi, (_m, num) => {
      return `<button type="button" class="inline-source-ref" data-source-num="${num}" title="Inspect SOURCE ${num}">SOURCE ${num}</button>`;
    });
  }

  return text.replace(/\u0000CODE(\d+)\u0000/g, (_m, idx) => codeSpans[Number(idx)] || "");
}

function renderSafeMarkdown(container, rawMarkdown, citations = []) {
  const src = String(rawMarkdown || "").replace(/\r\n/g, "\n");
  const lines = src.split("\n");
  const hasCitations = Array.isArray(citations) && citations.length > 0;
  const html = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];
    const trimmed = line.trim();

    if (trimmed.startsWith("```")) {
      const lang = trimmed.slice(3).trim() || "text";
      const codeLines = [];
      i += 1;
      while (i < lines.length && !lines[i].trim().startsWith("```")) {
        codeLines.push(lines[i]);
        i += 1;
      }
      if (i < lines.length) i += 1;
      html.push(
        `<div class="code-block-wrap"><div class="code-block-header"><span>${escapeHtml(lang)}</span>` +
          `<button type="button" class="copy-code-btn">Copy</button></div>` +
          `<pre><code>${escapeHtml(codeLines.join("\n"))}</code></pre></div>`
      );
      continue;
    }

    if (!trimmed) { i += 1; continue; }
    if (/^(-{3,}|\*{3,}|_{3,})$/.test(trimmed)) { html.push("<hr />"); i += 1; continue; }

    const hMatch = trimmed.match(/^(#{1,4})\s+(.+)$/);
    if (hMatch) {
      const lvl = hMatch[1].length;
      html.push(`<h${lvl}>${formatInlineMarkdown(hMatch[2], hasCitations)}</h${lvl}>`);
      i += 1;
      continue;
    }

    if (trimmed.includes("|") && i + 1 < lines.length && /^\s*\|?[\s:-]+\|[\s|:-]+\|?\s*$/.test(lines[i + 1])) {
      const parseRow = (rl) => rl.trim().replace(/^\|/, "").replace(/\|$/, "").split("|").map((c) => formatInlineMarkdown(c.trim(), hasCitations));
      const headers = parseRow(lines[i]);
      i += 2;
      const rows = [];
      while (i < lines.length && lines[i].trim().includes("|") && lines[i].trim()) {
        rows.push(parseRow(lines[i]));
        i += 1;
      }
      html.push(
        `<div class="md-table-wrap"><table class="md-table"><thead><tr>${headers.map((h) => `<th>${h}</th>`).join("")}</tr></thead>` +
          `<tbody>${rows.map((r) => `<tr>${r.map((c) => `<td>${c}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`
      );
      continue;
    }

    if (trimmed.startsWith(">")) {
      const bq = [];
      while (i < lines.length && lines[i].trim().startsWith(">")) {
        bq.push(formatInlineMarkdown(lines[i].trim().replace(/^>\s?/, ""), hasCitations));
        i += 1;
      }
      html.push(`<blockquote>${bq.join("<br />")}</blockquote>`);
      continue;
    }

    if (/^[-*+]\s+/.test(trimmed)) {
      const items = [];
      while (i < lines.length && /^[-*+]\s+/.test(lines[i].trim())) {
        items.push(`<li>${formatInlineMarkdown(lines[i].trim().replace(/^[-*+]\s+/, ""), hasCitations)}</li>`);
        i += 1;
      }
      html.push(`<ul>${items.join("")}</ul>`);
      continue;
    }

    if (/^\d+\.\s+/.test(trimmed)) {
      const items = [];
      while (i < lines.length && /^\d+\.\s+/.test(lines[i].trim())) {
        items.push(`<li>${formatInlineMarkdown(lines[i].trim().replace(/^\d+\.\s+/, ""), hasCitations)}</li>`);
        i += 1;
      }
      html.push(`<ol>${items.join("")}</ol>`);
      continue;
    }

    const para = [];
    while (i < lines.length) {
      const l = lines[i].trim();
      if (!l || l.startsWith("```") || /^(#{1,4})\s+/.test(l) || l.startsWith(">") || /^[-*+]\s+/.test(l) || /^\d+\.\s+/.test(l) || /^(-{3,}|\*{3,}|_{3,})$/.test(l)) {
        break;
      }
      para.push(formatInlineMarkdown(lines[i], hasCitations));
      i += 1;
    }
    if (para.length) html.push(`<p>${para.join("<br />")}</p>`);
  }

  container.innerHTML = html.join("\n");

  container.querySelectorAll(".copy-code-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const codeEl = btn.closest(".code-block-wrap")?.querySelector("code");
      if (!codeEl) return;
      try {
        await navigator.clipboard.writeText(codeEl.textContent || "");
        btn.textContent = "Copied!";
        setTimeout(() => { btn.textContent = "Copy"; }, 1400);
      } catch { btn.textContent = "Failed"; }
    });
  });

  if (hasCitations) {
    container.querySelectorAll(".inline-source-ref").forEach((btn) => {
      btn.addEventListener("click", () => {
        const num = btn.getAttribute("data-source-num");
        const match = citations.find((c) => (c.source_id || "").toUpperCase() === `SOURCE ${num}`) || citations[Number(num) - 1];
        if (match) openEvidenceDrawer(match);
      });
    });
  }
}

// ==========================================
// 2. Evidence Drawer (PDF #page=N Deep-Link)
// ==========================================

function openEvidenceDrawer(citation) {
  const drawer = document.getElementById("evidenceDrawer");
  if (!drawer || !citation) return;

  document.getElementById("drawerSourceId").textContent = citation.source_id || "SOURCE";
  document.getElementById("drawerDocName").textContent = citation.document_name || "Unknown Document";

  const meta = document.getElementById("drawerMeta");
  meta.innerHTML = "";
  const pills = [citation.category || "General", `Page / Sheet ${citation.page_number || 1}`];
  if (citation.standard) pills.push(`${citation.standard}${citation.version_year ? ` (${citation.version_year})` : ""}`);
  if (citation.clause_id) pills.push(citation.clause_id);
  if (citation.section) pills.push(citation.section);
  const sc = formatScore(citation.score);
  if (sc) pills.push(`Relevance: ${sc}`);

  pills.forEach((txt) => {
    const span = document.createElement("span");
    span.className = "drawer-meta-pill";
    span.textContent = txt;
    meta.appendChild(span);
  });

  document.getElementById("drawerExcerpt").textContent =
    citation.excerpt || "Excerpt was not stored for this legacy citation. Open the source file to inspect.";

  const link = document.getElementById("drawerOpenLink");
  const isPdf = (citation.document_name || "").toLowerCase().endsWith(".pdf");
  const pageFrag = isPdf && citation.page_number ? `#page=${encodeURIComponent(citation.page_number)}` : "";
  if (citation.relative_path) {
    link.href = `${DOCS_URL}/download?relative_path=${encodeURIComponent(citation.relative_path)}${pageFrag}`;
    link.classList.remove("hidden");
  } else if (citation.document_name) {
    link.href = `${DOCS_URL}/download?filename=${encodeURIComponent(citation.document_name)}${pageFrag}`;
    link.classList.remove("hidden");
  } else {
    link.classList.add("hidden");
  }
  link.textContent = isPdf ? `Open PDF (p. ${citation.page_number || 1})` : "Open Source File";
  drawer.classList.remove("hidden");
}

function renderInlineCitations(container, citations) {
  if (!container || !citations || citations.length === 0) return;
  container.querySelector(".citations-wrapper")?.remove();

  const wrapper = document.createElement("div");
  wrapper.className = "citations-wrapper";
  const header = document.createElement("div");
  header.className = "citations-header";
  header.textContent = `Sources Referenced (${citations.length}) — click to inspect excerpt`;
  wrapper.appendChild(header);

  const list = document.createElement("div");
  list.className = "citations-list";
  citations.forEach((c) => {
    const chip = document.createElement("button");
    chip.type = "button";
    chip.className = "citation-chip";
    chip.title = `${c.standard || c.category || "General"} | Score: ${formatScore(c.score)}`;

    const tag = document.createElement("span");
    tag.className = "citation-tag";
    tag.textContent = c.source_id || "SOURCE";
    const doc = document.createElement("span");
    doc.className = "citation-doc";
    doc.textContent = c.document_name || "Document";
    const page = document.createElement("span");
    page.className = "citation-page";
    page.textContent = `p. ${c.page_number || 1}`;
    chip.appendChild(tag);
    chip.appendChild(doc);
    chip.appendChild(page);
    const sc = formatScore(c.score);
    if (sc) {
      const s = document.createElement("span");
      s.className = "citation-score";
      s.textContent = sc;
      chip.appendChild(s);
    }
    chip.addEventListener("click", () => openEvidenceDrawer(c));
    list.appendChild(chip);
  });
  wrapper.appendChild(list);
  container.appendChild(wrapper);
}

// ==========================================
// 3. Conflicts, Verification, Feedback & Trace
// ==========================================

function renderConflictsAndMeta(container, opts) {
  container.querySelector(".conflict-banner")?.remove();
  container.querySelector(".bot-meta-bar")?.remove();
  container.querySelector(".trace-panel")?.remove();

  const { answerText, messageId, strength, rewrittenQuery, verification, provenance, trace, userPrompt, onRegenerate } = opts;

  if (verification?.conflicts?.length) {
    const cb = document.createElement("div");
    cb.className = "conflict-banner";
    cb.textContent = `⚠ Source Conflict: ${verification.conflicts.map((c) => c.message).join(" | ")}`;
    container.appendChild(cb);
  }

  const bar = document.createElement("div");
  bar.className = "bot-meta-bar";

  if (strength) {
    const b = document.createElement("span");
    b.className = `strength-badge ${strength.toLowerCase().replace(/\s+/g, "-")}`;
    b.textContent = `Evidence: ${strength}`;
    bar.appendChild(b);
  }

  if (verification && verification.status && verification.status !== "empty") {
    const vb = document.createElement("span");
    vb.className = `strength-badge ${verification.status}`;
    if (verification.status === "verified") {
      vb.textContent = `✓ Verified`;
    } else if (verification.status === "warning") {
      const n = (verification.unverified_claims || []).length;
      vb.textContent = n ? `⚠ Verify ${n} claim(s)` : "⚠ Check versions";
      vb.title = (verification.unverified_claims || []).join(", ");
    } else {
      vb.textContent = `⚠ Invalid ref: ${(verification.invalid_citations || []).join(", ")}`;
    }
    bar.appendChild(vb);
  }

  if (rewrittenQuery) {
    const rw = document.createElement("span");
    rw.className = "rewrite-pill";
    rw.title = `Retrieved with rewritten query: ${rewrittenQuery}`;
    rw.textContent = `Searched: "${rewrittenQuery}"`;
    bar.appendChild(rw);
  }

  if (answerText) {
    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "msg-action-btn";
    copyBtn.textContent = "Copy";
    copyBtn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(answerText);
        copyBtn.textContent = "Copied!";
        setTimeout(() => { copyBtn.textContent = "Copy"; }, 1400);
      } catch { copyBtn.textContent = "Failed"; }
    });
    bar.appendChild(copyBtn);
  }

  if (userPrompt && onRegenerate) {
    const regenBtn = document.createElement("button");
    regenBtn.type = "button";
    regenBtn.className = "msg-action-btn";
    regenBtn.textContent = "Regenerate";
    regenBtn.addEventListener("click", () => onRegenerate(userPrompt));
    bar.appendChild(regenBtn);
  }

  // Feedback 👍 / 👎 buttons
  if (messageId) {
    const upBtn = document.createElement("button");
    upBtn.type = "button";
    upBtn.className = "msg-action-btn";
    upBtn.textContent = "👍";
    upBtn.title = "Helpful grounded answer";
    upBtn.addEventListener("click", async () => {
      const r = await fetch(`${API_URL}/messages/${messageId}/feedback`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ rating: 1 }),
      });
      if (r.ok) upBtn.classList.add("voted");
    });

    const downBtn = document.createElement("button");
    downBtn.type = "button";
    downBtn.className = "msg-action-btn";
    downBtn.textContent = "👎";
    downBtn.title = "Report issue & optionally promote to eval benchmark";
    downBtn.addEventListener("click", async () => {
      const reason = prompt("Reason tag (wrong_clause / outdated_version / missing_doc / hallucination):", "wrong_clause");
      if (reason === null) return;
      const r = await fetch(`${API_URL}/messages/${messageId}/feedback`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ rating: -1, reason: reason.trim() || "other" }),
      });
      if (r.ok) {
        downBtn.classList.add("voted");
        const fb = await r.json();
        if (confirm("Add this query to your Golden Eval Benchmark?")) {
          await fetch(`${API_URL}/feedback/${fb.id}/promote-eval`, { method: "POST" });
        }
      }
    });
    bar.appendChild(upBtn);
    bar.appendChild(downBtn);
  }

  // Collapsible Pipeline Trace & Provenance Inspector
  let tracePanel = null;
  if (trace || provenance) {
    tracePanel = document.createElement("div");
    tracePanel.className = "trace-panel hidden";
    const lines = [];
    if (trace) {
      lines.push(`<div><strong>Retrieval:</strong> ${escapeHtml(trace.retrieval_mode || "")} | <strong>Model:</strong> ${escapeHtml(trace.model || "")} (${escapeHtml(trace.profile || "")})</div>`);
      lines.push(`<div><strong>Candidates:</strong> Dense=${trace.candidates_dense ?? 0}, FTS5=${trace.candidates_fts ?? 0}, Parents expanded=${trace.parents_expanded ?? 0}</div>`);
      if (trace.sub_queries?.length > 1) lines.push(`<div><strong>Sub-queries:</strong> ${escapeHtml(trace.sub_queries.join(" ; "))}</div>`);
      if (trace.cross_refs_expanded?.length) lines.push(`<div><strong>1-Hop Cross-Refs:</strong> ${escapeHtml(trace.cross_refs_expanded.join(", "))}</div>`);
      if (trace.token_budget) {
        const tb = trace.token_budget;
        lines.push(`<div><strong>Token Budget:</strong> ${tb.total_prompt_est} / ${tb.num_ctx} (evidence=${tb.evidence_tokens}, history=${tb.history_tokens})</div>`);
      }
      if (trace.timings_ms) {
        const tm = trace.timings_ms;
        lines.push(`<div><strong>Latency (ms):</strong> embed=${tm.embed ?? 0}, search=${tm.search ?? 0}, rerank=${tm.rerank ?? 0}, gen=${tm.generation ?? 0}</div>`);
      }
    }
    if (provenance?.seal_sha256) {
      lines.push(`<div class="trace-seal"><strong>Seal SHA-256:</strong> ${escapeHtml(provenance.seal_sha256)}</div>`);
    }
    tracePanel.innerHTML = lines.join("");

    const traceBtn = document.createElement("button");
    traceBtn.type = "button";
    traceBtn.className = "msg-action-btn";
    traceBtn.textContent = "Trace";
    traceBtn.addEventListener("click", () => tracePanel.classList.toggle("hidden"));
    bar.appendChild(traceBtn);
  }

  container.appendChild(bar);
  if (tracePanel) container.appendChild(tracePanel);
}

function initTheme() {
  const themeToggle = document.getElementById("themeToggle");
  const savedTheme = localStorage.getItem("staarken_theme") || "dark";
  document.documentElement.setAttribute("data-theme", savedTheme);
  if (themeToggle) themeToggle.textContent = savedTheme === "dark" ? "☀️ Light Mode" : "🌙 Dark Mode";
}

// ==========================================
// 4. DOM Initialization
// ==========================================

document.addEventListener("DOMContentLoaded", () => {
  const messagesArea = document.getElementById("messagesArea");
  const userInput = document.getElementById("userInput");
  const sendBtn = document.getElementById("sendBtn");
  const themeToggle = document.getElementById("themeToggle");
  const statusBar = document.getElementById("statusBar");
  const interruptBtn = document.getElementById("interruptBtn");
  const categoryScope = document.getElementById("categoryScope");
  const topKSelect = document.getElementById("topKSelect");
  const includeSupersededChk = document.getElementById("includeSupersededChk");
  const workspaceSelect = document.getElementById("workspaceSelect");
  const addWorkspaceBtn = document.getElementById("addWorkspaceBtn");
  const activeModelPill = document.getElementById("activeModelPill");
  const newChatBtn = document.getElementById("newChatBtn");
  const chatHistoryList = document.getElementById("chatHistoryList");
  const toggleSidebarBtn = document.getElementById("toggleSidebarBtn");
  const sidebar = document.getElementById("sidebar");
  const exportChatBtn = document.getElementById("exportChatBtn");
  const evidenceDrawer = document.getElementById("evidenceDrawer");
  const closeDrawerBtn = document.getElementById("closeDrawerBtn");

  // Health
  const healthBadgeBtn = document.getElementById("healthBadgeBtn");
  const healthDot = document.getElementById("healthDot");
  const healthText = document.getElementById("healthText");
  const healthPopover = document.getElementById("healthPopover");
  const healthDetails = document.getElementById("healthDetails");
  const toggleWatcherBtn = document.getElementById("toggleWatcherBtn");

  // Modals
  const uploadModal = document.getElementById("uploadModal");
  const libraryModal = document.getElementById("libraryModal");
  const studioModal = document.getElementById("studioModal");
  const deleteModal = document.getElementById("deleteModal");
  const openUploadBtn = document.getElementById("openUploadBtn");
  const openLibraryBtn = document.getElementById("openLibraryBtn");
  const openStudioBtn = document.getElementById("openStudioBtn");
  const openDeleteBtn = document.getElementById("openDeleteBtn");

  // Upload
  const submitUploadBtn = document.getElementById("submitUploadBtn");
  const fileInput = document.getElementById("fileInput");
  const dropZone = document.getElementById("dropZone");
  const selectedFilesList = document.getElementById("selectedFilesList");
  const uploadProgressBar = document.getElementById("uploadProgressBar");
  const uploadProgressFill = document.getElementById("uploadProgressFill");
  const uploadFolderSelect = document.getElementById("uploadFolderSelect");
  const uploadRedactPiiChk = document.getElementById("uploadRedactPiiChk");
  const uploadStatusText = document.getElementById("uploadStatusText");

  // Library
  const librarySearchInput = document.getElementById("librarySearchInput");
  const libraryCategoryFilter = document.getElementById("libraryCategoryFilter");
  const refreshLibraryBtn = document.getElementById("refreshLibraryBtn");
  const libraryTableBody = document.getElementById("libraryTableBody");
  const librarySummaryText = document.getElementById("librarySummaryText");
  const indexingBanner = document.getElementById("indexingBanner");

  // Delete
  const submitDeleteBtn = document.getElementById("submitDeleteBtn");
  const deleteFolderSelect = document.getElementById("deleteFolderSelect");
  const deleteFileSelect = document.getElementById("deleteFileSelect");
  const deleteStatusText = document.getElementById("deleteStatusText");

  function setStatusText(el, msg, isError = false) {
    if (!el) return;
    el.textContent = msg;
    el.classList.toggle("error", isError);
  }
  function updateExportButton() { if (exportChatBtn) exportChatBtn.disabled = !currentConversationId; }

  // ----------------------------------------
  // A. Workspaces
  // ----------------------------------------
  async function loadWorkspaces() {
    if (!workspaceSelect) return;
    try {
      const res = await fetch("/api/workspaces");
      if (!res.ok) return;
      const list = await res.json();
      workspaceSelect.innerHTML = "";
      list.forEach((ws) => {
        const opt = document.createElement("option");
        opt.value = ws.id;
        opt.textContent = ws.name;
        workspaceSelect.appendChild(opt);
      });
      if (list.some((w) => w.id === activeWorkspaceId)) {
        workspaceSelect.value = activeWorkspaceId;
      } else {
        activeWorkspaceId = "baseline";
      }
    } catch {}
  }

  workspaceSelect?.addEventListener("change", () => {
    activeWorkspaceId = workspaceSelect.value || "baseline";
    loadSessions();
  });

  addWorkspaceBtn?.addEventListener("click", async () => {
    const name = prompt("New client engagement workspace name:");
    if (!name || !name.trim()) return;
    const res = await fetch("/api/workspaces", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: name.trim(), include_baseline: true }),
    });
    if (res.ok) {
      const ws = await res.json();
      activeWorkspaceId = ws.id;
      await loadWorkspaces();
      loadSessions();
    } else {
      const err = await res.json().catch(() => ({}));
      alert(err.detail || "Could not create workspace.");
    }
  });

  // ----------------------------------------
  // B. Health & Auto-Watcher
  // ----------------------------------------
  async function refreshHealth() {
    try {
      const res = await fetch("/api/health");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const h = await res.json();

      if (activeModelPill) {
        activeModelPill.textContent = `${h.llm_model} · ${h.active_profile || "balanced"}`;
      }
      watcherRunning = Boolean(h.watcher?.running);
      if (toggleWatcherBtn) {
        toggleWatcherBtn.textContent = watcherRunning ? "Stop Auto-Watcher" : "Start Auto-Watcher";
      }

      healthDot.className = "health-dot";
      if (h.ingestion?.running) {
        healthDot.classList.add("warn");
        healthText.textContent = `Indexing ${h.ingestion.processed || 0}/${h.ingestion.total || 0}...`;
      } else if (h.status === "healthy") {
        healthDot.classList.add("ok");
        healthText.textContent = `Ready · ${(h.qdrant?.points_count ?? 0).toLocaleString()} chunks`;
      } else if (h.status === "ollama_offline") {
        healthDot.classList.add("err");
        healthText.textContent = "Ollama Offline";
      } else if (h.status === "missing_model") {
        healthDot.classList.add("warn");
        healthText.textContent = "Model Missing";
      } else {
        healthDot.classList.add("err");
        healthText.textContent = "Degraded";
      }

      healthDetails.innerHTML = "";
      [
        ["Version", `v${h.version || "?"}`],
        ["Ollama", h.ollama?.reachable ? "Connected" : "Offline"],
        ["LLM", `${h.llm_model} (${h.ollama?.llm_ready ? "OK" : "Missing"})`],
        ["Embedding", `${h.embedding_model} (${h.ollama?.embedding_ready ? "OK" : "Missing"})`],
        ["Qdrant", `${h.qdrant?.points_count ?? 0} chunks`],
        ["SQLite FTS5", `${h.bm25?.indexed_chunks ?? 0} chunks`],
        ["Reranker", `${h.reranker?.state || "?"} (${h.reranker?.backend || "none"})`],
        ["Tabular Tables", String(h.tabular_tables ?? 0)],
        ["Auto-Watcher", watcherRunning ? "Running" : "Paused"],
      ].forEach(([k, v]) => {
        const row = document.createElement("div");
        row.className = "popover-row";
        const a = document.createElement("span"); a.textContent = k;
        const b = document.createElement("strong"); b.textContent = v;
        row.appendChild(a); row.appendChild(b);
        healthDetails.appendChild(row);
      });
    } catch {
      healthDot.className = "health-dot err";
      healthText.textContent = "Backend Error";
    }
  }

  toggleWatcherBtn?.addEventListener("click", async () => {
    const res = await fetch("/api/watcher/toggle", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ enabled: !watcherRunning }),
    });
    if (res.ok) refreshHealth();
  });

  if (healthBadgeBtn && healthPopover) {
    healthBadgeBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      healthPopover.classList.toggle("hidden");
      refreshHealth();
    });
    document.addEventListener("click", (e) => {
      if (!healthPopover.contains(e.target) && e.target !== healthBadgeBtn) {
        healthPopover.classList.add("hidden");
      }
    });
  }

  // ----------------------------------------
  // C. Modal & Drawer Controls
  // ----------------------------------------
  document.querySelectorAll("[data-close]").forEach((btn) => {
    btn.addEventListener("click", (e) => {
      e.preventDefault();
      const target = document.getElementById(btn.getAttribute("data-close"));
      if (target) target.classList.add("hidden");
      if (target === libraryModal) stopStatusPolling();
    });
  });

  [uploadModal, libraryModal, studioModal, deleteModal].forEach((modal) => {
    modal?.addEventListener("click", (e) => {
      if (e.target === modal) {
        modal.classList.add("hidden");
        if (modal === libraryModal) stopStatusPolling();
      }
    });
  });

  closeDrawerBtn?.addEventListener("click", () => evidenceDrawer?.classList.add("hidden"));

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      [uploadModal, libraryModal, studioModal, deleteModal].forEach((m) => m?.classList.add("hidden"));
      evidenceDrawer?.classList.add("hidden");
      healthPopover?.classList.add("hidden");
      stopStatusPolling();
    }
  });

  // ----------------------------------------
  // D. Upload Modal (Batch + PII Redaction)
  // ----------------------------------------
  function renderSelectedFiles() {
    if (!selectedFilesList) return;
    selectedFilesList.innerHTML = "";
    selectedUploadFiles.forEach((file, idx) => {
      const row = document.createElement("div");
      row.className = "selected-file-item";
      const label = document.createElement("span");
      label.textContent = `${file.name} (${formatBytes(file.size)})`;
      const rm = document.createElement("button");
      rm.type = "button";
      rm.className = "history-action-btn delete";
      rm.textContent = "×";
      rm.addEventListener("click", () => { selectedUploadFiles.splice(idx, 1); renderSelectedFiles(); });
      row.appendChild(label); row.appendChild(rm);
      selectedFilesList.appendChild(row);
    });
  }

  openUploadBtn?.addEventListener("click", () => {
    selectedUploadFiles = [];
    if (fileInput) fileInput.value = "";
    renderSelectedFiles();
    uploadProgressBar?.classList.add("hidden");
    if (uploadProgressFill) uploadProgressFill.style.width = "0%";
    setStatusText(uploadStatusText, "");
    uploadModal?.classList.remove("hidden");
  });

  fileInput?.addEventListener("change", () => {
    selectedUploadFiles = Array.from(fileInput.files || []);
    renderSelectedFiles();
  });

  if (dropZone) {
    ["dragenter", "dragover"].forEach((ev) => dropZone.addEventListener(ev, (e) => { e.preventDefault(); dropZone.classList.add("drag-over"); }));
    ["dragleave", "drop"].forEach((ev) => dropZone.addEventListener(ev, (e) => { e.preventDefault(); dropZone.classList.remove("drag-over"); }));
    dropZone.addEventListener("drop", (e) => {
      const dropped = Array.from(e.dataTransfer?.files || []);
      if (dropped.length) { selectedUploadFiles = [...selectedUploadFiles, ...dropped]; renderSelectedFiles(); }
    });
  }

  submitUploadBtn?.addEventListener("click", async () => {
    if (!selectedUploadFiles.length) {
      setStatusText(uploadStatusText, "Please select at least one file.", true);
      return;
    }
    const formData = new FormData();
    selectedUploadFiles.forEach((f) => formData.append("files", f));
    formData.append("target_folder", uploadFolderSelect.value);
    formData.append("workspace_id", activeWorkspaceId);
    formData.append("redact_pii", uploadRedactPiiChk?.checked ? "true" : "false");

    uploadProgressBar?.classList.remove("hidden");
    if (uploadProgressFill) uploadProgressFill.style.width = "40%";
    setStatusText(uploadStatusText, `Uploading ${selectedUploadFiles.length} file(s)...`);
    submitUploadBtn.disabled = true;

    try {
      const res = await fetch(`${DOCS_URL}/upload-batch`, { method: "POST", body: formData });
      const data = await res.json();
      if (uploadProgressFill) uploadProgressFill.style.width = "100%";
      if (res.ok && data.saved?.length) {
        setStatusText(uploadStatusText, `Uploaded ${data.saved.length} file(s) to ${data.category}. Indexing...`);
        startStatusPolling();
        refreshHealth();
        setTimeout(() => { uploadModal?.classList.add("hidden"); }, 1200);
      } else {
        setStatusText(uploadStatusText, data.errors?.[0]?.error || data.detail || "Upload failed", true);
      }
    } catch (err) {
      setStatusText(uploadStatusText, `Network error: ${err.message}`, true);
    } finally {
      submitUploadBtn.disabled = false;
    }
  });

  // ----------------------------------------
  // E. Manage Library (Std/Year + Lifecycle Toggle)
  // ----------------------------------------
  function stopStatusPolling() { if (statusPollTimer) { clearInterval(statusPollTimer); statusPollTimer = null; } }
  function startStatusPolling() {
    stopStatusPolling();
    statusPollTimer = setInterval(async () => {
      await refreshHealth();
      if (!libraryModal?.classList.contains("hidden")) await loadLibraryDocuments();
      try {
        const res = await fetch(`${DOCS_URL}/status`);
        if (res.ok && !(await res.json()).ingestion?.running) stopStatusPolling();
      } catch { stopStatusPolling(); }
    }, 2500);
  }

  function renderLibraryTable() {
    if (!libraryTableBody) return;
    const q = (librarySearchInput?.value || "").trim().toLowerCase();
    const cat = libraryCategoryFilter?.value || "ALL";
    const filtered = libraryDocsCache.filter((d) => {
      if (cat !== "ALL" && d.category !== cat) return false;
      if (q && !(d.filename || "").toLowerCase().includes(q) && !(d.standard || "").toLowerCase().includes(q)) return false;
      return true;
    });

    libraryTableBody.innerHTML = "";
    if (!filtered.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td"); td.colSpan = 7; td.className = "table-empty";
      td.textContent = "No matching documents found.";
      tr.appendChild(td); libraryTableBody.appendChild(tr);
      if (librarySummaryText) librarySummaryText.textContent = "0 documents shown";
      return;
    }

    let totalChunks = 0;
    filtered.forEach((doc) => {
      totalChunks += Number(doc.chunks_count) || 0;
      const tr = document.createElement("tr");

      const tdName = document.createElement("td");
      tdName.textContent = doc.filename + (doc.pii_redacted ? " 🔒" : "");
      tdName.title = doc.relative_path || doc.filename;

      const tdStd = document.createElement("td");
      tdStd.textContent = doc.standard ? `${doc.standard}${doc.version_year ? ` (${doc.version_year})` : ""}` : (doc.version_year || "-");

      const tdCat = document.createElement("td"); tdCat.textContent = doc.category;
      const tdChunks = document.createElement("td"); tdChunks.textContent = String(doc.chunks_count ?? 0);

      // Clickable ACTIVE / SUPERSEDED toggle pill
      const tdLife = document.createElement("td");
      const lifeBtn = document.createElement("button");
      lifeBtn.type = "button";
      const curLife = (doc.lifecycle_status || "ACTIVE").toUpperCase();
      lifeBtn.className = `status-pill clickable ${curLife.toLowerCase()}`;
      lifeBtn.textContent = curLife;
      lifeBtn.title = "Click to toggle ACTIVE / SUPERSEDED edition";
      lifeBtn.addEventListener("click", async () => {
        const next = curLife === "ACTIVE" ? "SUPERSEDED" : "ACTIVE";
        const r = await fetch(`${DOCS_URL}/${doc.id}/lifecycle`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ lifecycle_status: next }),
        });
        if (r.ok) loadLibraryDocuments();
      });
      tdLife.appendChild(lifeBtn);

      const tdStatus = document.createElement("td");
      const pill = document.createElement("span");
      const st = (doc.status || "INDEXED").toUpperCase();
      pill.className = `status-pill ${st.toLowerCase()}`;
      pill.textContent = st;
      if (doc.error_message) pill.title = doc.error_message;
      tdStatus.appendChild(pill);

      const tdAct = document.createElement("td");
      const wrap = document.createElement("div"); wrap.className = "row-actions";
      const openLink = document.createElement("a");
      openLink.className = "mini-btn"; openLink.textContent = "Open"; openLink.target = "_blank"; openLink.rel = "noopener noreferrer";
      openLink.href = doc.relative_path
        ? `${DOCS_URL}/download?relative_path=${encodeURIComponent(doc.relative_path)}`
        : `${DOCS_URL}/download?folder=${encodeURIComponent(doc.folder)}&filename=${encodeURIComponent(doc.filename)}`;

      const reBtn = document.createElement("button");
      reBtn.type = "button"; reBtn.className = "mini-btn"; reBtn.textContent = "Re-index";
      reBtn.addEventListener("click", async () => {
        const r = await fetch(`${DOCS_URL}/${doc.id}/reindex`, { method: "POST" });
        if (r.ok) { await loadLibraryDocuments(); startStatusPolling(); }
      });

      const delBtn = document.createElement("button");
      delBtn.type = "button"; delBtn.className = "mini-btn danger"; delBtn.textContent = "Delete";
      delBtn.addEventListener("click", async () => {
        if (!confirm(`Purge '${doc.filename}' from '${doc.folder}' and index?`)) return;
        const r = await fetch(`${DOCS_URL}/purge?folder=${encodeURIComponent(doc.folder)}&filename=${encodeURIComponent(doc.filename)}`, { method: "DELETE" });
        if (r.ok) { await loadLibraryDocuments(); refreshHealth(); }
      });

      wrap.appendChild(openLink); wrap.appendChild(reBtn); wrap.appendChild(delBtn);
      tdAct.appendChild(wrap);

      tr.appendChild(tdName); tr.appendChild(tdStd); tr.appendChild(tdCat);
      tr.appendChild(tdChunks); tr.appendChild(tdLife); tr.appendChild(tdStatus); tr.appendChild(tdAct);
      libraryTableBody.appendChild(tr);
    });
    if (librarySummaryText) librarySummaryText.textContent = `${filtered.length} document(s) · ${totalChunks.toLocaleString()} chunks`;
  }

  async function loadLibraryDocuments() {
    try {
      const [lr, sr] = await Promise.all([
        fetch(`${DOCS_URL}/list?workspace_id=${encodeURIComponent(activeWorkspaceId)}`),
        fetch(`${DOCS_URL}/status`),
      ]);
      if (lr.ok) { libraryDocsCache = await lr.json(); renderLibraryTable(); }
      if (sr.ok && indexingBanner) {
        const st = await sr.json();
        if (st.ingestion?.running) {
          indexingBanner.classList.remove("hidden");
          indexingBanner.textContent = `Indexing: ${st.ingestion.current_file || "..."} (${st.ingestion.processed}/${st.ingestion.total})`;
        } else if (st.ingestion?.last_error) {
          indexingBanner.classList.remove("hidden");
          indexingBanner.textContent = `Warning: ${st.ingestion.last_error}`;
        } else { indexingBanner.classList.add("hidden"); }
      }
    } catch {}
  }

  openLibraryBtn?.addEventListener("click", async () => {
    libraryModal?.classList.remove("hidden");
    await loadLibraryDocuments();
    startStatusPolling();
  });
  librarySearchInput?.addEventListener("input", renderLibraryTable);
  libraryCategoryFilter?.addEventListener("change", renderLibraryTable);
  refreshLibraryBtn?.addEventListener("click", loadLibraryDocuments);

  // ----------------------------------------
  // F. Copilot Studio (Workflows, Tabular SQL, Eval, Models, PII)
  // ----------------------------------------
  document.querySelectorAll(".studio-tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      document.querySelectorAll(".studio-tab").forEach((t) => t.classList.remove("active"));
      document.querySelectorAll(".studio-pane").forEach((p) => p.classList.add("hidden"));
      tab.classList.add("active");
      const name = tab.getAttribute("data-tab");
      document.getElementById(`pane-${name}`)?.classList.remove("hidden");
      if (name === "workflows") loadWorkflowRuns();
      if (name === "tabular") loadTabularTables();
      if (name === "eval") loadEvalPanel();
      if (name === "models") loadModelsPanel();
    });
  });

  openStudioBtn?.addEventListener("click", () => {
    studioModal?.classList.remove("hidden");
    loadWorkflowRuns();
  });

  function setWfExportEnabled(runId) {
    activeWorkflowRunId = runId;
    document.querySelectorAll("[data-wf-fmt]").forEach((btn) => { btn.disabled = !runId; });
  }

  document.querySelectorAll("[data-wf-fmt]").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (!activeWorkflowRunId) return;
      const fmt = btn.getAttribute("data-wf-fmt");
      window.location.href = `/api/workflows/${encodeURIComponent(activeWorkflowRunId)}/export?format=${encodeURIComponent(fmt)}`;
    });
  });

  async function loadWorkflowRuns() {
    const listEl = document.getElementById("wfRunsList");
    if (!listEl) return;
    const res = await fetch("/api/workflows");
    if (!res.ok) return;
    const runs = await res.json();
    listEl.innerHTML = "";
    runs.forEach((r) => {
      const div = document.createElement("div");
      div.className = "run-item";
      const t = document.createElement("span"); t.textContent = r.title;
      const dt = document.createElement("span"); dt.textContent = r.created_at;
      div.appendChild(t); div.appendChild(dt);
      div.addEventListener("click", async () => {
        const dr = await fetch(`/api/workflows/${encodeURIComponent(r.id)}`);
        if (!dr.ok) return;
        const d = await dr.json();
        document.getElementById("wfOutputTitle").textContent = d.title;
        renderSafeMarkdown(document.getElementById("wfOutputArea"), d.output_markdown || "", []);
        setWfExportEnabled(d.id);
      });
      listEl.appendChild(div);
    });
  }

  document.getElementById("runWorkflowBtn")?.addEventListener("click", async () => {
    const btn = document.getElementById("runWorkflowBtn");
    const status = document.getElementById("wfStatusText");
    const title = (document.getElementById("wfTitleInput")?.value || "").trim() || "Staarken Compliance Deliverable";
    const payload = {
      workflow_type: document.getElementById("wfTypeSelect").value,
      title,
      target_frameworks: document.getElementById("wfFrameworksInput").value,
      input_text: document.getElementById("wfInputText").value,
      category: categoryScope?.value || "ALL",
      workspace_id: activeWorkspaceId,
      include_superseded: Boolean(includeSupersededChk?.checked),
    };
    btn.disabled = true; setStatusText(status, "Running structured workflow...");
    try {
      const res = await fetch("/api/workflows/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (res.ok) {
        document.getElementById("wfOutputTitle").textContent = data.title;
        renderSafeMarkdown(document.getElementById("wfOutputArea"), data.output_markdown || "", []);
        setWfExportEnabled(data.id);
        setStatusText(status, "Completed! Export as .xlsx, .docx, or .md.");
        loadWorkflowRuns();
      } else {
        setStatusText(status, data.detail || "Workflow failed", true);
      }
    } catch (e) {
      setStatusText(status, e.message, true);
    } finally { btn.disabled = false; }
  });

  // Tabular SQL
  async function loadTabularTables() {
    const el = document.getElementById("tabularTablesList");
    const res = await fetch(`/api/tabular/tables?workspace_id=${encodeURIComponent(activeWorkspaceId)}`);
    if (!res.ok || !el) return;
    const tables = await res.json();
    el.innerHTML = "";
    if (!tables.length) {
      el.textContent = "No spreadsheet tables registered yet. Upload or re-index an .xlsx/.csv file.";
      return;
    }
    tables.forEach((t) => {
      const card = document.createElement("div");
      card.className = "table-card";
      const strong = document.createElement("strong"); strong.textContent = t.table_name;
      const info = document.createElement("div"); info.textContent = `${t.document_name} · ${t.row_count} rows · cols: ${t.columns.join(", ")}`;
      card.appendChild(strong); card.appendChild(info);
      card.addEventListener("click", () => {
        document.getElementById("tabularSqlInput").value = `SELECT * FROM "${t.table_name}" LIMIT 25`;
      });
      el.appendChild(card);
    });
  }

  document.getElementById("runTabularSqlBtn")?.addEventListener("click", async () => {
    const sql = document.getElementById("tabularSqlInput").value;
    const st = document.getElementById("tabularStatusText");
    const wrap = document.getElementById("tabularResultsWrap");
    const res = await fetch("/api/tabular/query", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ sql }),
    });
    const data = await res.json();
    wrap.innerHTML = "";
    if (!res.ok) { setStatusText(st, data.detail || "SQL error", true); return; }
    setStatusText(st, `${data.row_count} row(s)${data.truncated ? " (truncated)" : ""}`);
    const tbl = document.createElement("table"); tbl.className = "library-table";
    const thead = document.createElement("thead"); const hr = document.createElement("tr");
    (data.columns || []).forEach((c) => { const th = document.createElement("th"); th.textContent = c; hr.appendChild(th); });
    thead.appendChild(hr); tbl.appendChild(thead);
    const tbody = document.createElement("tbody");
    (data.rows || []).forEach((row) => {
      const tr = document.createElement("tr");
      row.forEach((v) => { const td = document.createElement("td"); td.textContent = v == null ? "" : String(v); tr.appendChild(td); });
      tbody.appendChild(tr);
    });
    tbl.appendChild(tbody); wrap.appendChild(tbl);
  });

  // Eval Benchmark
  async function loadEvalPanel() {
    const [cr, rr] = await Promise.all([fetch("/api/eval/cases"), fetch("/api/eval/runs")]);
    if (cr.ok) {
      const cases = await cr.json();
      const body = document.getElementById("evalCasesBody");
      body.innerHTML = "";
      cases.forEach((c) => {
        const tr = document.createElement("tr");
        [c.query, c.category, (c.expected_doc_keywords || []).join(", "), c.expect_abstain ? "Abstain" : "Retrieve"].forEach((txt) => {
          const td = document.createElement("td"); td.textContent = txt; tr.appendChild(td);
        });
        const tdA = document.createElement("td");
        const del = document.createElement("button"); del.type = "button"; del.className = "mini-btn danger"; del.textContent = "Delete";
        del.addEventListener("click", async () => { await fetch(`/api/eval/cases/${c.id}`, { method: "DELETE" }); loadEvalPanel(); });
        tdA.appendChild(del); tr.appendChild(tdA); body.appendChild(tr);
      });
    }
    if (rr.ok) {
      const runs = await rr.json();
      if (runs.length) renderEvalMetrics(runs[0]);
    }
  }

  function renderEvalMetrics(run) {
    const grid = document.getElementById("evalMetricsRow");
    if (!grid) return;
    grid.innerHTML = "";
    [
      ["Recall@K", `${(run.recall_at_k * 100).toFixed(0)}%`],
      ["MRR", run.mrr.toFixed(2)],
      ["NDCG@K", run.ndcg_at_k.toFixed(2)],
      ["Term Cov", `${(run.term_coverage * 100).toFixed(0)}%`],
      ["Abstain Acc", `${(run.abstention_accuracy * 100).toFixed(0)}%`],
      ["Avg Latency", `${run.avg_latency_ms.toFixed(0)} ms`],
    ].forEach(([lbl, val]) => {
      const card = document.createElement("div"); card.className = "metric-card";
      const v = document.createElement("div"); v.className = "metric-val"; v.textContent = val;
      const l = document.createElement("div"); l.className = "metric-label"; l.textContent = lbl;
      card.appendChild(v); card.appendChild(l); grid.appendChild(card);
    });
  }

  document.getElementById("runEvalBtn")?.addEventListener("click", async () => {
    const btn = document.getElementById("runEvalBtn");
    const st = document.getElementById("evalStatusText");
    btn.disabled = true; setStatusText(st, "Running benchmark...");
    try {
      const res = await fetch(`/api/eval/run?top_k=${topKSelect?.value || 8}`, { method: "POST" });
      const data = await res.json();
      if (res.ok) {
        renderEvalMetrics(data);
        setStatusText(st, `Completed ${data.total_cases} cases (${data.retrieval_mode})`);
      } else { setStatusText(st, data.detail || "Eval failed", true); }
    } finally { btn.disabled = false; }
  });

  document.getElementById("addEvalCaseBtn")?.addEventListener("click", async () => {
    const query = (document.getElementById("evalQueryInput").value || "").trim();
    const kw = (document.getElementById("evalDocKwInput").value || "").trim();
    if (!query) return;
    await fetch("/api/eval/cases", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ query, category: categoryScope?.value || "ALL", expected_doc_keywords: kw ? [kw] : [], expected_terms: [] }),
    });
    document.getElementById("evalQueryInput").value = "";
    document.getElementById("evalDocKwInput").value = "";
    loadEvalPanel();
  });

  // Models & Privacy
  async function loadModelsPanel() {
    const res = await fetch("/api/models");
    if (!res.ok) return;
    const d = await res.json();
    const profSel = document.getElementById("modelProfileSelect");
    if (profSel) profSel.value = d.config.active_profile;
    const modSel = document.getElementById("llmModelSelect");
    modSel.innerHTML = "";
    const list = d.ollama?.models?.length ? d.ollama.models : [d.config.llm_model];
    list.forEach((m) => {
      const opt = document.createElement("option"); opt.value = m; opt.textContent = m;
      modSel.appendChild(opt);
    });
    modSel.value = d.config.llm_model;
    document.getElementById("hardwareInfoBox").textContent =
      `CPU Threads: ${d.hardware.cpu_count}\n` +
      `RAM: ${d.hardware.ram_available_gb} GB free / ${d.hardware.ram_total_gb} GB total\n` +
      `Reranker: ${d.reranker.backend} (${d.reranker.state})\n` +
      `ONNX weights present: ${d.reranker.onnx_available ? "Yes" : "No (models/reranker/)"}`;
  }

  document.getElementById("saveModelCfgBtn")?.addEventListener("click", async () => {
    const res = await fetch("/api/models/select", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        llm_model: document.getElementById("llmModelSelect").value,
        profile: document.getElementById("modelProfileSelect").value,
      }),
    });
    if (res.ok) {
      setStatusText(document.getElementById("modelStatusText"), "Model configuration updated.");
      refreshHealth();
    }
  });

  document.getElementById("runPiiScanBtn")?.addEventListener("click", async () => {
    const txt = document.getElementById("piiTestInput").value;
    const res = await fetch("/api/pii/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: txt, redact: true }),
    });
    const d = await res.json();
    const st = document.getElementById("piiStatusText");
    if (d.has_sensitive_data) {
      setStatusText(st, `Detected: ${Object.entries(d.findings).map(([k, v]) => `${k}(${v})`).join(", ")}`);
    } else {
      setStatusText(st, "No sensitive patterns detected.");
    }
    document.getElementById("piiResultBox").textContent = d.text || "";
  });

  // ----------------------------------------
  // G. Quick Delete Modal
  // ----------------------------------------
  async function populateDeleteFileList(folderName) {
    if (!deleteFileSelect) return;
    deleteFileSelect.innerHTML = "";
    try {
      const res = await fetch(`${DOCS_URL}/by-folder/${encodeURIComponent(folderName)}`);
      const files = res.ok ? await res.json() : [];
      const h = document.createElement("option"); h.value = "";
      h.textContent = files.length ? "-- Select a document to purge --" : "No files found in this folder";
      deleteFileSelect.appendChild(h);
      files.forEach((f) => { const o = document.createElement("option"); o.value = f; o.textContent = f; deleteFileSelect.appendChild(o); });
    } catch {}
  }

  openDeleteBtn?.addEventListener("click", () => {
    setStatusText(deleteStatusText, "");
    if (deleteFolderSelect) populateDeleteFileList(deleteFolderSelect.value);
    deleteModal?.classList.remove("hidden");
  });
  deleteFolderSelect?.addEventListener("change", () => populateDeleteFileList(deleteFolderSelect.value));

  submitDeleteBtn?.addEventListener("click", async () => {
    const folder = deleteFolderSelect.value; const filename = deleteFileSelect.value;
    if (!filename) { setStatusText(deleteStatusText, "Please select a document.", true); return; }
    if (!confirm(`Permanently purge '${filename}' from '${folder}', Qdrant, FTS5, and SQLite?`)) return;
    submitDeleteBtn.disabled = true;
    try {
      const res = await fetch(`${DOCS_URL}/purge?folder=${encodeURIComponent(folder)}&filename=${encodeURIComponent(filename)}`, { method: "DELETE" });
      const data = await res.json();
      if (res.ok) {
        setStatusText(deleteStatusText, `Purged ${filename}.`);
        refreshHealth();
        setTimeout(() => populateDeleteFileList(folder), 800);
      } else setStatusText(deleteStatusText, data.detail || "Purge failed", true);
    } finally { submitDeleteBtn.disabled = false; }
  });

  // ----------------------------------------
  // H. Theme, Sidebar, Export & Sessions
  // ----------------------------------------
  toggleSidebarBtn?.addEventListener("click", () => sidebar?.classList.toggle("closed"));
  themeToggle?.addEventListener("click", () => {
    const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem("staarken_theme", next);
    themeToggle.textContent = next === "dark" ? "☀️ Light Mode" : "🌙 Dark Mode";
  });

  exportChatBtn?.addEventListener("click", () => {
    if (!currentConversationId) return;
    const redact = confirm("Mask detected PII/secrets in the exported Markdown audit trail?\n\nOK = Redact PII, Cancel = Export verbatim.");
    window.location.href = `${API_URL}/conversations/${encodeURIComponent(currentConversationId)}/export?redact_pii=${redact}`;
  });

  document.querySelectorAll(".starter-chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      const p = chip.getAttribute("data-prompt");
      if (p && userInput) { userInput.value = p; submitQuery(); }
    });
  });

  userInput?.addEventListener("input", function () { this.style.height = "auto"; this.style.height = `${Math.min(160, this.scrollHeight)}px`; });
  userInput?.addEventListener("keydown", (e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); submitQuery(); } });
  sendBtn?.addEventListener("click", (e) => { e.preventDefault(); submitQuery(); });
  interruptBtn?.addEventListener("click", () => activeAbortController?.abort());

  function renderGreeting() {
    messagesArea.innerHTML = "";
    const box = document.createElement("div"); box.className = "greeting-box"; box.id = "greetingBox";
    const h1 = document.createElement("h1"); h1.textContent = "Hello, Staarken Infosec";
    const p = document.createElement("p"); p.textContent = "Local-first cybersecurity & compliance copilot with hybrid FTS5 + Qdrant retrieval, verification, and audit workflows.";
    const chips = document.createElement("div"); chips.className = "starter-chips";
    [
      ["DPDP obligations & penalties", "Summarize key obligations and penalties under the DPDP Act and Rules."],
      ["Compare breach duties", "Compare breach notification obligations across DPDP Act, IT Act Amendment Rules 2024, and ISO 27001."],
      ["ISO 27001 A.8.24", "Explain ISO 27001 A.8.24 cryptography control implementation steps."],
    ].forEach(([lbl, pr]) => {
      const b = document.createElement("button"); b.type = "button"; b.className = "starter-chip"; b.textContent = lbl;
      b.addEventListener("click", () => { userInput.value = pr; submitQuery(); });
      chips.appendChild(b);
    });
    box.appendChild(h1); box.appendChild(p); box.appendChild(chips);
    messagesArea.appendChild(box);
  }

  async function loadSessions() {
    if (!chatHistoryList) return;
    try {
      const res = await fetch(`${API_URL}/conversations?workspace_id=${encodeURIComponent(activeWorkspaceId)}`);
      if (!res.ok) return;
      const conversations = await res.json();
      chatHistoryList.innerHTML = "";
      conversations.forEach((conv) => {
        const row = document.createElement("div");
        row.className = `history-item-row ${conv.id === currentConversationId ? "active" : ""}`;
        const titleSpan = document.createElement("span"); titleSpan.className = "history-title";
        titleSpan.textContent = conv.title || "Untitled Session";
        titleSpan.addEventListener("click", () => loadConversation(conv.id));
        const acts = document.createElement("div"); acts.className = "history-actions";
        const ren = document.createElement("button"); ren.type = "button"; ren.className = "history-action-btn"; ren.textContent = "✎";
        ren.addEventListener("click", async (e) => {
          e.stopPropagation();
          const nt = prompt("Rename conversation:", conv.title || "");
          if (!nt || !nt.trim()) return;
          const r = await fetch(`${API_URL}/conversations/${encodeURIComponent(conv.id)}`, {
            method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ title: nt.trim() }),
          });
          if (r.ok) loadSessions();
        });
        const del = document.createElement("button"); del.type = "button"; del.className = "history-action-btn delete"; del.textContent = "×";
        del.addEventListener("click", async (e) => {
          e.stopPropagation();
          if (!confirm("Delete this conversation session?")) return;
          await fetch(`${API_URL}/conversations/${encodeURIComponent(conv.id)}`, { method: "DELETE" });
          if (currentConversationId === conv.id) { currentConversationId = null; updateExportButton(); renderGreeting(); }
          loadSessions();
        });
        acts.appendChild(ren); acts.appendChild(del);
        row.appendChild(titleSpan); row.appendChild(acts);
        chatHistoryList.appendChild(row);
      });
    } catch {}
  }

  async function loadConversation(convId) {
    try {
      const res = await fetch(`${API_URL}/conversations/${encodeURIComponent(convId)}`);
      if (!res.ok) return;
      const data = await res.json();
      currentConversationId = data.conversation_id; updateExportButton();
      messagesArea.innerHTML = ""; evidenceDrawer?.classList.add("hidden");
      let prevUserPrompt = "";
      (data.messages || []).forEach((msg) => {
        if (msg.role === "user") { prevUserPrompt = msg.content; appendMessage("user", msg.content); }
        else appendMessage("bot", msg.content, msg.citations || [], {
          messageId: msg.id, strength: msg.evidence_strength, verification: msg.verification,
          provenance: msg.provenance, trace: msg.trace, userPrompt: prevUserPrompt,
        });
      });
      loadSessions();
    } catch {}
  }

  newChatBtn?.addEventListener("click", () => {
    activeAbortController?.abort();
    currentConversationId = null; updateExportButton();
    evidenceDrawer?.classList.add("hidden");
    renderGreeting();
    userInput.value = ""; userInput.style.height = "auto"; userInput.focus();
    loadSessions();
  });

  function appendMessage(role, text, citations = [], meta = {}) {
    document.querySelector(".greeting-box")?.remove();
    const row = document.createElement("div"); row.className = `chat-row ${role}`;
    if (role === "user") {
      const bubble = document.createElement("div"); bubble.className = "user-bubble"; bubble.textContent = text;
      row.appendChild(bubble);
    } else {
      const botContainer = document.createElement("div"); botContainer.className = "bot-content";
      const md = document.createElement("div"); md.className = "bot-markdown";
      renderSafeMarkdown(md, text, citations);
      botContainer.appendChild(md);
      renderConflictsAndMeta(botContainer, {
        answerText: text, messageId: meta.messageId, strength: meta.strength, rewrittenQuery: meta.rewrittenQuery,
        verification: meta.verification, provenance: meta.provenance, trace: meta.trace,
        userPrompt: meta.userPrompt, onRegenerate: (p) => { userInput.value = p; submitQuery(); },
      });
      if (citations?.length) renderInlineCitations(botContainer, citations);
      row.appendChild(botContainer);
    }
    messagesArea.appendChild(row);
    messagesArea.scrollTop = messagesArea.scrollHeight;
  }

  // ----------------------------------------
  // I. rAF-Throttled Buffered SSE Streamer
  // ----------------------------------------
  async function submitQuery() {
    const query = userInput.value.trim();
    if (!query || activeAbortController) return;
    lastUserQuery = query;
    appendMessage("user", query);
    userInput.value = ""; userInput.style.height = "auto";
    statusBar?.classList.remove("hidden");
    sendBtn.disabled = true; userInput.disabled = true;

    const botRow = document.createElement("div"); botRow.className = "chat-row bot";
    const botContent = document.createElement("div"); botContent.className = "bot-content";
    const botMarkdown = document.createElement("div"); botMarkdown.className = "bot-markdown";
    botContent.appendChild(botMarkdown); botRow.appendChild(botContent);
    messagesArea.appendChild(botRow);

    activeAbortController = new AbortController();
    let accumulatedText = "";
    let currentCitations = [];
    let currentStrength = "";
    let currentRewritten = null;
    let currentTrace = null;
    let currentVerification = null;
    let currentProvenance = null;
    let savedMessageId = null;
    let streamError = null;
    let renderScheduled = false;

    const scheduleMarkdownRender = () => {
      if (renderScheduled) return;
      renderScheduled = true;
      requestAnimationFrame(() => {
        renderScheduled = false;
        renderSafeMarkdown(botMarkdown, accumulatedText, currentCitations);
        messagesArea.scrollTop = messagesArea.scrollHeight;
      });
    };

    const processSseFrame = (frame) => {
      const dataLines = frame.split(/\r?\n/).filter((l) => l.startsWith("data:")).map((l) => l.slice(5).trimStart());
      if (!dataLines.length) return;
      let payload;
      try { payload = JSON.parse(dataLines.join("\n")); } catch { return; }

      if (payload.type === "session") { currentConversationId = payload.conversation_id; updateExportButton(); }
      else if (payload.type === "citations") {
        currentCitations = Array.isArray(payload.citations) ? payload.citations : [];
        if (currentCitations.length) renderInlineCitations(botContent, currentCitations);
      } else if (payload.type === "meta") {
        currentStrength = payload.evidence_strength || "";
        currentRewritten = payload.rewritten_query || null;
        currentTrace = payload.trace || null;
      } else if (payload.type === "audit") {
        currentVerification = payload.verification || null;
        currentProvenance = payload.provenance || null;
        if (payload.trace) currentTrace = payload.trace;
      } else if (payload.type === "saved") {
        savedMessageId = payload.message_id || null;
      } else if (payload.type === "token") {
        accumulatedText += payload.content || "";
        scheduleMarkdownRender();
      } else if (payload.type === "error") {
        streamError = payload.message || "Unknown streaming error.";
      }
    };

    try {
      const response = await fetch(`${API_URL}/stream`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          query,
          conversation_id: currentConversationId,
          category: categoryScope?.value || "ALL",
          workspace_id: activeWorkspaceId,
          include_superseded: Boolean(includeSupersededChk?.checked),
          top_k: topKSelect ? Number(topKSelect.value) : 8,
        }),
        signal: activeAbortController.signal,
      });
      if (!response.ok || !response.body) throw new Error(`HTTP ${response.status}`);

      const reader = response.body.getReader();
      const decoder = new TextDecoder("utf-8");
      let buffer = "";
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const frames = buffer.split(/\r?\n\r?\n/);
        buffer = frames.pop() || "";
        frames.forEach(processSseFrame);
      }
      buffer += decoder.decode();
      if (buffer.trim()) processSseFrame(buffer);

      renderSafeMarkdown(botMarkdown, accumulatedText, currentCitations);
      if (streamError) {
        const ed = document.createElement("div"); ed.className = "stream-error-banner"; ed.textContent = streamError;
        botContent.appendChild(ed);
      }
      renderConflictsAndMeta(botContent, {
        answerText: accumulatedText, messageId: savedMessageId, strength: currentStrength,
        rewrittenQuery: currentRewritten, verification: currentVerification, provenance: currentProvenance,
        trace: currentTrace, userPrompt: lastUserQuery, onRegenerate: (p) => { userInput.value = p; submitQuery(); },
      });
      if (currentCitations.length) renderInlineCitations(botContent, currentCitations);
      loadSessions();
      refreshHealth();
    } catch (err) {
      if (err.name === "AbortError") {
        accumulatedText += "\n\n*[Generation stopped by user]*";
        renderSafeMarkdown(botMarkdown, accumulatedText, currentCitations);
      } else {
        const ed = document.createElement("div"); ed.className = "stream-error-banner"; ed.textContent = `Stream error: ${err.message}`;
        botContent.appendChild(ed);
      }
    } finally {
      activeAbortController = null;
      statusBar?.classList.add("hidden");
      sendBtn.disabled = false; userInput.disabled = false; userInput.focus();
    }
  }

  // Boot
  initTheme();
  loadWorkspaces();
  loadSessions();
  refreshHealth();
});
