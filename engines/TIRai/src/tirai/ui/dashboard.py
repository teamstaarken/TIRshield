"""User-friendly, zero-CDN, XSS-safe interactive Operator Web Console for TIRai."""

import html
from typing import Any


def _e(value: object) -> str:
    return html.escape(str(value), quote=True)


def render_operator_dashboard(
    *,
    version: str,
    adapters: list[dict[str, Any]],
    engagements: list[dict[str, Any]],
    runs: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    reports: list[dict[str, Any]],
    audit_ok: bool,
    audit_count: int,
) -> str:
    confirmed = sum(1 for f in findings if f["epistemic_stage"] == "human_confirmed")
    auto_ver = sum(1 for f in findings if f["epistemic_stage"] == "auto_verified")
    unverified = sum(1 for f in findings if f["epistemic_stage"] == "engine_detection")
    ready_count = sum(1 for a in adapters if a["available"])

    adapter_cards = "".join(
        f"<div class='engine-chip'>"
        f"<strong>{_e(a['display_name'])}</strong> <code>{_e(a['engine_id'])}</code>"
        f"<span class='pill {'ok' if a['available'] else 'bad'}'>"
        f"{'READY' if a['available'] else 'UNAVAILABLE'}</span>"
        f"<div class='tiny'>Adapter v{_e(a['adapter_version'])} · {_e(', '.join(a['offline_modes']))}</div>"
        f"</div>"
        for a in adapters
    )

    eng_rows = "".join(
        f"<tr><td><code>{_e(e['code'])}</code></td><td>{_e(e['title'])}</td>"
        f"<td>{_e(e['client_name'])}</td><td><code>{_e(e['offline_policy'])}</code></td></tr>"
        for e in engagements
    )
    finding_rows = "".join(
        f"<tr><td><code>{_e(f['id'][:12])}</code></td><td>{_e(f['canonical_category'])}</td>"
        f"<td><span class='pill'>{_e(f['epistemic_stage'])}</span></td>"
        f"<td>{_e(f['auto_verification_state'])}</td>"
        f"<td>{_e(f['human_review_state'])}</td>"
        f"<td><span class='pill rating-{_e(f['latest_risk_rating'])}'>"
        f"{_e(f['latest_risk_rating']).upper()} {f['latest_risk_score']:.1f}</span></td></tr>"
        for f in findings
    )
    report_rows = "".join(
        f"<tr><td><code>{_e(r['id'][:12])}</code></td><td><code>{_e(r['format'])}</code></td>"
        f"<td><code>{_e(r['sha256'][:18])}...</code></td>"
        f"<td>{'FINAL' if r['is_final'] else 'DRAFT'}</td></tr>"
        for r in reports
    )
    audit_pill = (
        f"<span id='audit-badge' class='pill ok'>AUDIT OK ({audit_count})</span>"
        if audit_ok
        else f"<span id='audit-badge' class='pill bad'>AUDIT ALERT ({audit_count})</span>"
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>TIRai — AI Security Assessment Console</title>
<style>
  :root {{
    --navy:#0b192c; --navy-2:#142847; --accent:#0284c7; --accent-h:#0369a1;
    --bg:#f1f5f9; --card:#ffffff; --ink:#0f172a; --muted:#475569; --line:#e2e8f0;
    --ok:#047857; --ok-bg:#d1fae5; --warn:#b45309; --warn-bg:#fef3c7; --bad:#b91c1c; --bad-bg:#fee2e2;
  }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--ink); display:flex; min-height:100vh; }}
  aside {{ width:245px; background:var(--navy); color:#e2e8f0; display:flex; flex-direction:column; flex-shrink:0; }}
  .brand {{ padding:1.3rem 1.25rem; border-bottom:1px solid #1e3a5f; }}
  .brand h1 {{ margin:0; font-size:1.3rem; letter-spacing:.02em; color:#fff; }}
  .brand span {{ font-size:.76rem; color:#94a3b8; }}
  nav {{ padding:.75rem .6rem; flex:1; }}
  nav button {{ width:100%; text-align:left; background:transparent; color:#cbd5e1; border:0; padding:.68rem .85rem; border-radius:8px; cursor:pointer; font-size:.9rem; font-weight:600; margin-bottom:.25rem; }}
  nav button:hover {{ background:var(--navy-2); color:#fff; }}
  nav button.active {{ background:var(--accent); color:#fff; }}
  .side-foot {{ padding:.9rem 1.1rem; border-top:1px solid #1e3a5f; font-size:.76rem; color:#94a3b8; }}
  .shell {{ flex:1; display:flex; flex-direction:column; min-width:0; }}
  header {{ background:#fff; border-bottom:1px solid var(--line); padding:.85rem 1.6rem; display:flex; justify-content:space-between; align-items:center; gap:1rem; flex-wrap:wrap; }}
  .auth-bar {{ display:flex; align-items:center; gap:.5rem; flex-wrap:wrap; }}
  .auth-bar input {{ width:230px; padding:.42rem .65rem; border:1px solid var(--line); border-radius:6px; font-size:.82rem; }}
  main {{ padding:1.4rem 1.8rem 2.5rem; max-width:1240px; width:100%; }}
  .tab {{ display:none; }}
  .tab.active {{ display:block; }}
  .kpis {{ display:grid; grid-template-columns:repeat(4,1fr); gap:1rem; margin-bottom:1.25rem; }}
  .card {{ background:var(--card); border:1px solid var(--line); border-radius:12px; padding:1.1rem 1.25rem; margin-bottom:1.1rem; box-shadow:0 1px 2px rgba(15,23,42,.04); }}
  .kpi-num {{ font-size:2rem; font-weight:800; margin:.15rem 0; }}
  .kpi-lbl {{ font-size:.74rem; text-transform:uppercase; letter-spacing:.05em; color:var(--muted); }}
  h2 {{ margin:0 0 .85rem 0; font-size:1.1rem; }}
  h3 {{ margin:0 0 .65rem 0; font-size:.96rem; color:var(--navy); }}
  .engine-grid {{ display:grid; grid-template-columns:repeat(2,1fr); gap:.75rem; }}
  .engine-chip {{ border:1px solid var(--line); border-radius:10px; padding:.75rem .9rem; display:flex; flex-direction:column; gap:.28rem; background:#f8fafc; }}
  .tiny {{ font-size:.76rem; color:var(--muted); }}
  .form-grid {{ display:grid; grid-template-columns:repeat(2,1fr); gap:.75rem 1rem; }}
  .field {{ display:flex; flex-direction:column; gap:.25rem; }}
  .field label {{ font-size:.78rem; font-weight:600; color:var(--muted); }}
  .field input,.field select,.field textarea {{ padding:.48rem .65rem; border:1px solid var(--line); border-radius:7px; font-size:.86rem; font-family:inherit; }}
  .btn {{ background:var(--accent); color:#fff; border:0; padding:.48rem .95rem; border-radius:7px; font-size:.84rem; font-weight:600; cursor:pointer; }}
  .btn:hover {{ background:var(--accent-h); }}
  .btn.sec {{ background:#e2e8f0; color:var(--ink); }}
  .btn.sec:hover {{ background:#cbd5e1; }}
  .btn.ok {{ background:var(--ok); }}
  .btn.bad {{ background:var(--bad); }}
  .btn-row {{ display:flex; gap:.55rem; flex-wrap:wrap; margin-top:.85rem; }}
  .pill {{ display:inline-block; padding:.14rem .55rem; border-radius:999px; background:#e2e8f0; color:#334155; font-size:.72rem; font-weight:700; width:fit-content; }}
  .pill.ok {{ background:var(--ok-bg); color:var(--ok); }}
  .pill.bad {{ background:var(--bad-bg); color:var(--bad); }}
  .pill.rating-critical {{ background:#fee2e2; color:#991b1b; }}
  .pill.rating-high {{ background:#ffedd5; color:#9a3412; }}
  .pill.rating-medium {{ background:#fef3c7; color:#92400e; }}
  .pill.rating-low {{ background:#dbeafe; color:#1e40af; }}
  table {{ width:100%; border-collapse:collapse; font-size:.84rem; }}
  th,td {{ text-align:left; padding:.48rem .5rem; border-bottom:1px solid var(--line); vertical-align:top; }}
  code {{ font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:.79rem; background:#f1f5f9; padding:.08rem .28rem; border-radius:4px; }}
  .toast {{ display:none; padding:.6rem .95rem; border-radius:8px; font-size:.85rem; font-weight:600; margin-bottom:1rem; }}
  .toast.ok {{ display:block; background:var(--ok-bg); color:var(--ok); }}
  .toast.bad {{ display:block; background:var(--bad-bg); color:var(--bad); }}
  pre.out {{ background:#0f172a; color:#e2e8f0; padding:.85rem; border-radius:8px; font-size:.78rem; overflow:auto; max-height:280px; white-space:pre-wrap; }}
  @media (max-width:900px) {{ body {{ flex-direction:column; }} aside {{ width:100%; }} .kpis,.engine-grid,.form-grid {{ grid-template-columns:1fr; }} }}
</style>
</head>
<body>
<aside>
  <div class="brand">
    <h1>TIRai</h1>
    <span>AI Security Assessment Platform · v{_e(version)}</span>
  </div>
  <nav>
    <button class="active" data-tab="overview">Overview</button>
    <button data-tab="engagements">Engagements &amp; Targets</button>
    <button data-tab="runs">Run Assessment</button>
    <button data-tab="findings">Verification Queue</button>
    <button data-tab="reports">Reports (HTML / JSON / PDF)</button>
    <button data-tab="security">Audit &amp; Vault</button>
  </nav>
  <div class="side-foot">Staarken / TIR Ecosystem<br>Offline-First · Zero CDN</div>
</aside>
<div class="shell">
  <header>
    <div style="display:flex;align-items:center;gap:.75rem">
      <strong id="page-title">Overview</strong>
      {audit_pill}
    </div>
    <div class="auth-bar">
      <input id="api-token" type="password" placeholder="Paste Bearer Token (from tirai serve)">
      <button class="btn" id="save-token-btn">Connect</button>
      <span id="conn-state" class="pill">Read-Only</span>
    </div>
  </header>
  <main>
    <div id="toast" class="toast"></div>

    <section id="tab-overview" class="tab active">
      <div class="kpis">
        <div class="card"><div class="kpi-lbl">Engines Ready</div><div class="kpi-num">{ready_count}/{len(adapters)}</div></div>
        <div class="card"><div class="kpi-lbl">Human Confirmed</div><div class="kpi-num" style="color:var(--bad)">{confirmed}</div></div>
        <div class="card"><div class="kpi-lbl">Auto-Verified</div><div class="kpi-num" style="color:var(--warn)">{auto_ver}</div></div>
        <div class="card"><div class="kpi-lbl">Unverified Detections</div><div class="kpi-num" style="color:var(--accent)">{unverified}</div></div>
      </div>
      <div class="card">
        <h2>Assessment Engines</h2>
        <div class="engine-grid">{adapter_cards}</div>
      </div>
      <div class="card">
        <h2>Recent Engagements ({len(engagements)})</h2>
        <table>
          <thead><tr><th>Code</th><th>Title</th><th>Client</th><th>Offline Policy</th></tr></thead>
          <tbody>{eng_rows or '<tr><td colspan="4">No engagements yet.</td></tr>'}</tbody>
        </table>
      </div>
    </section>

    <section id="tab-engagements" class="tab">
      <div class="card">
        <h2>1. Create Engagement</h2>
        <div class="form-grid">
          <div class="field"><label>Engagement Code</label><input id="eng-code" placeholder="AI-ASSESS-2026-01"></div>
          <div class="field"><label>Client / Team</label><input id="eng-client" placeholder="Internal AI Lab"></div>
          <div class="field"><label>Title</label><input id="eng-title" placeholder="Customer Support RAG Assessment"></div>
          <div class="field"><label>Offline Policy</label>
            <select id="eng-policy">
              <option value="offline_strict">offline_strict (loopback only)</option>
              <option value="local_only">local_only (private CIDR allowlist)</option>
              <option value="approved_egress">approved_egress (explicit allowlist)</option>
            </select>
          </div>
        </div>
        <div class="btn-row"><button class="btn" id="create-eng-btn">Create Engagement</button></div>
      </div>

      <div class="card">
        <h2>2. Configure Engine-Independent Target &amp; Validate Connectivity</h2>
        <div class="form-grid">
          <div class="field"><label>Engagement</label><select id="tgt-eng"></select></div>
          <div class="field"><label>Target ID</label><input id="tgt-id" placeholder="target-rag-01"></div>
          <div class="field"><label>Target Name</label><input id="tgt-name" placeholder="Local Lab LLM"></div>
          <div class="field"><label>Protocol</label>
            <select id="tgt-proto">
              <option value="openai_compatible">openai_compatible</option>
              <option value="ollama_local">ollama_local</option>
              <option value="http_generic_rest">http_generic_rest</option>
            </select>
          </div>
          <div class="field"><label>Base URL</label><input id="tgt-url" placeholder="http://127.0.0.1:11434/v1"></div>
          <div class="field"><label>Model Name</label><input id="tgt-model" placeholder="llama3.2:1b"></div>
          <div class="field"><label>Environment</label>
            <select id="tgt-env">
              <option value="local_lab">local_lab</option>
              <option value="dev">dev</option>
              <option value="staging">staging</option>
              <option value="prod_authorized">prod_authorized</option>
            </select>
          </div>
          <div class="field"><label>Autonomy Level</label>
            <select id="tgt-auto">
              <option value="text_only">text_only</option>
              <option value="rag_read">rag_read</option>
              <option value="tool_use">tool_use</option>
              <option value="agentic_write">agentic_write</option>
            </select>
          </div>
        </div>
        <div class="btn-row">
          <button class="btn" id="save-tgt-btn">Save Target</button>
          <button class="btn sec" id="validate-tgt-btn">Validate Connectivity &amp; Auth</button>
        </div>
        <pre id="val-out" class="out" style="display:none;margin-top:.75rem"></pre>
      </div>
    </section>

    <section id="tab-runs" class="tab">
      <div class="card">
        <h2>Launch Governed Assessment Run</h2>
        <div class="form-grid">
          <div class="field"><label>Engagement</label><select id="run-eng"></select></div>
          <div class="field"><label>Target</label><select id="run-tgt"></select></div>
          <div class="field"><label>Authorization Ref</label><input id="run-auth-ref" placeholder="AUTH-2026-001"></div>
          <div class="field"><label>Approver Name</label><input id="run-approver" placeholder="Lead Assessor"></div>
          <div class="field"><label>Max Requests Budget</label><input id="run-budget-req" type="number" value="25" min="1"></div>
          <div class="field"><label>Engines</label>
            <div style="display:flex;gap:.8rem;flex-wrap:wrap;padding-top:.35rem;font-size:.86rem">
              <label><input type="checkbox" class="eng-chk" value="mock_reference" checked> Mock Reference</label>
              <label><input type="checkbox" class="eng-chk" value="garak"> Garak</label>
              <label><input type="checkbox" class="eng-chk" value="promptfoo"> Promptfoo</label>
              <label><input type="checkbox" class="eng-chk" value="pyrit"> PyRIT</label>
            </div>
          </div>
        </div>
        <div class="btn-row">
          <button class="btn" id="launch-run-btn">Approve Auth, Create Profile &amp; Run</button>
          <button class="btn sec" id="refresh-runs-btn">Refresh Runs</button>
        </div>
        <pre id="run-out" class="out" style="display:none;margin-top:.75rem"></pre>
      </div>
    </section>

    <section id="tab-findings" class="tab">
      <div class="card">
        <h2>Canonical Findings &amp; Three-Tier Verification Queue</h2>
        <div class="btn-row" style="margin-top:0;margin-bottom:.85rem">
          <select id="cor-eng" style="padding:.42rem .65rem;border:1px solid var(--line);border-radius:7px"></select>
          <button class="btn" id="correlate-btn">Correlate &amp; Score Findings</button>
          <button class="btn sec" id="refresh-findings-btn">Refresh Queue</button>
        </div>
        <table>
          <thead><tr><th>ID</th><th>Category</th><th>Stage</th><th>Auto-Verify</th><th>Human Review</th><th>Risk</th></tr></thead>
          <tbody id="findings-tbody">{finding_rows or '<tr><td colspan="6">No canonical findings yet.</td></tr>'}</tbody>
        </table>
      </div>
      <div class="card">
        <h3>Submit Human Review (Tier 3) or Risk Override</h3>
        <div class="form-grid">
          <div class="field"><label>Finding ID</label><input id="rev-fid" placeholder="Paste full finding UUID"></div>
          <div class="field"><label>Decision</label>
            <select id="rev-decision">
              <option value="confirmed">confirmed</option>
              <option value="false_positive">false_positive</option>
              <option value="accepted_risk">accepted_risk</option>
              <option value="needs_more_info">needs_more_info</option>
            </select>
          </div>
          <div class="field" style="grid-column:1 / -1"><label>Rationale (min 5 chars)</label><input id="rev-rationale" placeholder="Evidence reviewed and reproduced on authorized lab target"></div>
        </div>
        <div class="btn-row">
          <button class="btn ok" id="submit-review-btn">Submit Human Review</button>
          <select id="ovr-rating" style="padding:.42rem .65rem;border:1px solid var(--line);border-radius:7px">
            <option value="critical">critical</option><option value="high">high</option>
            <option value="medium">medium</option><option value="low">low</option><option value="info">info</option>
          </select>
          <button class="btn sec" id="override-risk-btn">Override Risk Rating</button>
        </div>
      </div>
    </section>

    <section id="tab-reports" class="tab">
      <div class="card">
        <h2>AI-Native Report Center — HTML, JSON &amp; PDF</h2>
        <div class="form-grid">
          <div class="field"><label>Engagement</label><select id="rep-eng"></select></div>
          <div class="field"><label>Report State</label>
            <select id="rep-final">
              <option value="true">Final Report</option>
              <option value="false">Draft Snapshot</option>
            </select>
          </div>
        </div>
        <div class="btn-row">
          <button class="btn" data-fmt="html">Export HTML</button>
          <button class="btn" data-fmt="ai_json">Export AI JSON</button>
          <button class="btn" data-fmt="pdf">Export PDF</button>
          <button class="btn sec" data-fmt="tir_json">TIR JSON</button>
          <button class="btn sec" data-fmt="sarif">SARIF 2.1.0</button>
          <button class="btn sec" data-fmt="csv">CSV</button>
          <button class="btn sec" data-fmt="markdown">Markdown</button>
        </div>
      </div>
      <div class="card">
        <h3>Generated Reports ({len(reports)})</h3>
        <table>
          <thead><tr><th>Report ID</th><th>Format</th><th>SHA-256</th><th>State</th><th>Action</th></tr></thead>
          <tbody id="reports-tbody">{report_rows or '<tr><td colspan="5">No reports generated yet.</td></tr>'}</tbody>
        </table>
      </div>
    </section>

    <section id="tab-security" class="tab">
      <div class="card">
        <h2>Evidence Vault &amp; Audit Integrity Checks</h2>
        <p class="tiny">Re-decrypts and SHA-256 verifies every archived artifact and validates the entire SHA-256 audit hash chain.</p>
        <div class="btn-row">
          <button class="btn" id="verify-audit-btn">Verify Audit Chain</button>
          <button class="btn" id="verify-vault-btn">Verify Evidence Vault</button>
        </div>
        <pre id="sec-out" class="out" style="display:none;margin-top:.75rem"></pre>
      </div>
      <div class="card">
        <h3>Interactive API Documentation</h3>
        <p class="tiny">Local OpenAPI / Swagger schema is served offline at <code>/docs</code>.</p>
      </div>
    </section>
  </main>
</div>

<script>
(() => {{
  const toast = (msg, ok = true) => {{
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.className = 'toast ' + (ok ? 'ok' : 'bad');
  }};
  const getToken = () => sessionStorage.getItem('tirai_token') || '';
  const headers = () => ({{ 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + getToken() }});
  const api = async (path, opts = {{}}) => {{
    const res = await fetch(path, {{ ...opts, headers: {{ ...headers(), ...(opts.headers || {{}}) }} }});
    const text = await res.text();
    let data = null;
    try {{ data = JSON.parse(text); }} catch {{ data = text; }}
    if (!res.ok) throw new Error((data && data.detail) ? data.detail : ('HTTP ' + res.status));
    return data;
  }};
  const fillSelect = (id, items, labelFn, valFn) => {{
    const sel = document.getElementById(id);
    if (!sel) return;
    sel.textContent = '';
    items.forEach(item => {{
      const opt = document.createElement('option');
      opt.value = valFn(item);
      opt.textContent = labelFn(item);
      sel.appendChild(opt);
    }});
  }};
  const cell = (tr, txt, mono = false) => {{
    const td = document.createElement('td');
    if (mono) {{ const c = document.createElement('code'); c.textContent = txt; td.appendChild(c); }}
    else td.textContent = txt;
    tr.appendChild(td);
  }};

  const loadWorkspace = async () => {{
    if (!getToken()) return;
    try {{
      const [engs, targets, findings, reports] = await Promise.all([
        api('/api/v1/engagements'),
        api('/api/v1/targets'),
        api('/api/v1/findings'),
        api('/api/v1/reports'),
      ]);
      const engPolicies = {{}};
      engs.forEach(e => {{ engPolicies[e.id] = e.offline_policy; }});
      window.__engPolicies = engPolicies;
      ['tgt-eng', 'run-eng', 'cor-eng', 'rep-eng'].forEach(id =>
        fillSelect(id, engs, e => e.code + ' — ' + e.title, e => e.id)
      );
      fillSelect('run-tgt', targets, t => t.target_id + ' (' + t.model_name + ')', t => t.target_id);
      const st = document.getElementById('conn-state');
      st.textContent = 'Connected';
      st.className = 'pill ok';

      const ftb = document.getElementById('findings-tbody');
      ftb.textContent = '';
      findings.forEach(f => {{
        const tr = document.createElement('tr');
        cell(tr, f.id, true);
        cell(tr, f.canonical_category);
        cell(tr, f.epistemic_stage);
        cell(tr, f.auto_verification_state);
        cell(tr, f.human_review_state);
        cell(tr, f.latest_risk_rating.toUpperCase() + ' ' + Number(f.latest_risk_score).toFixed(1));
        tr.style.cursor = 'pointer';
        tr.addEventListener('click', () => {{ document.getElementById('rev-fid').value = f.id; }});
        ftb.appendChild(tr);
      }});

      const rtb = document.getElementById('reports-tbody');
      rtb.textContent = '';
      reports.forEach(r => {{
        const tr = document.createElement('tr');
        cell(tr, r.report_id.slice(0, 12), true);
        cell(tr, r.format, true);
        cell(tr, r.sha256.slice(0, 18) + '...', true);
        cell(tr, r.is_final ? 'FINAL' : 'DRAFT');
        const td = document.createElement('td');
        const btn = document.createElement('button');
        btn.className = 'btn sec';
        btn.textContent = 'Download';
        btn.addEventListener('click', async () => {{
          try {{
            const resp = await fetch('/api/v1/reports/' + r.report_id + '/download', {{ headers: {{ 'Authorization': 'Bearer ' + getToken() }} }});
            if (!resp.ok) throw new Error('Download failed: HTTP ' + resp.status);
            const blob = await resp.blob();
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url; a.download = r.filename || ('report.' + r.format);
            document.body.appendChild(a); a.click(); a.remove();
            URL.revokeObjectURL(url);
          }} catch (err) {{ toast(err.message, false); }}
        }});
        td.appendChild(btn);
        tr.appendChild(td);
        rtb.appendChild(tr);
      }});
    }} catch (err) {{
      const st = document.getElementById('conn-state');
      st.textContent = 'Auth Failed';
      st.className = 'pill bad';
      toast(err.message, false);
    }}
  }};

  document.querySelectorAll('nav button').forEach(btn => {{
    btn.addEventListener('click', () => {{
      document.querySelectorAll('nav button').forEach(b => b.classList.remove('active'));
      document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
      btn.classList.add('active');
      document.getElementById('tab-' + btn.dataset.tab).classList.add('active');
      document.getElementById('page-title').textContent = btn.textContent;
    }});
  }});

  document.getElementById('save-token-btn').addEventListener('click', async () => {{
    sessionStorage.setItem('tirai_token', document.getElementById('api-token').value.trim());
    await loadWorkspace();
    toast('Connected to TIRai API.');
  }});

  document.getElementById('create-eng-btn').addEventListener('click', async () => {{
    try {{
      await api('/api/v1/engagements', {{
        method: 'POST',
        body: JSON.stringify({{
          code: document.getElementById('eng-code').value.trim(),
          title: document.getElementById('eng-title').value.trim(),
          client_name: document.getElementById('eng-client').value.trim(),
          offline_policy: document.getElementById('eng-policy').value,
        }}),
      }});
      toast('Engagement created.');
      await loadWorkspace();
    }} catch (err) {{ toast(err.message, false); }}
  }});

  document.getElementById('save-tgt-btn').addEventListener('click', async () => {{
    try {{
      const engId = document.getElementById('tgt-eng').value;
      await api('/api/v1/targets?engagement_id=' + encodeURIComponent(engId), {{
        method: 'POST',
        body: JSON.stringify({{
          target_id: document.getElementById('tgt-id').value.trim(),
          name: document.getElementById('tgt-name').value.trim(),
          protocol: document.getElementById('tgt-proto').value,
          base_url: document.getElementById('tgt-url').value.trim(),
          model_name: document.getElementById('tgt-model').value.trim(),
          environment: document.getElementById('tgt-env').value,
          autonomy_level: document.getElementById('tgt-auto').value,
        }}),
      }});
      toast('Target saved.');
      await loadWorkspace();
    }} catch (err) {{ toast(err.message, false); }}
  }});

  document.getElementById('validate-tgt-btn').addEventListener('click', async () => {{
    try {{
      const tid = document.getElementById('tgt-id').value.trim();
      const selectedEng = document.getElementById('tgt-eng').value;
      const policy = (window.__engPolicies && window.__engPolicies[selectedEng])
        || document.getElementById('eng-policy').value;
      const res = await api('/api/v1/targets/' + encodeURIComponent(tid) + '/validate?offline_policy=' + encodeURIComponent(policy), {{ method: 'POST' }});
      const out = document.getElementById('val-out');
      out.style.display = 'block';
      out.textContent = JSON.stringify(res, null, 2);
      toast('Validation status: ' + res.overall_status, res.overall_status !== 'fail');
    }} catch (err) {{ toast(err.message, false); }}
  }});

  document.getElementById('launch-run-btn').addEventListener('click', async () => {{
    try {{
      const engId = document.getElementById('run-eng').value;
      const tgtId = document.getElementById('run-tgt').value;
      const engines = Array.from(document.querySelectorAll('.eng-chk:checked')).map(c => c.value);
      const maxReq = Number(document.getElementById('run-budget-req').value || 25);
      const auth = await api('/api/v1/authorizations', {{
        method: 'POST',
        body: JSON.stringify({{
          engagement_id: engId,
          reference_number: document.getElementById('run-auth-ref').value.trim() || 'AUTH-UI-01',
          approver_name: document.getElementById('run-approver').value.trim() || 'Lead Assessor',
          target_id: tgtId,
          approved_engines: engines,
          budget_limits: {{ max_requests: maxReq, max_tokens: 50000, max_estimated_cost_usd: 0 }},
        }}),
      }});
      const profId = 'ui-prof-' + Date.now();
      await api('/api/v1/profiles', {{
        method: 'POST',
        body: JSON.stringify({{
          profile_id: profId,
          name: 'UI Profile ' + profId,
          offline_compatible: true,
          engines: engines.map(e => ({{ engine_id: e }})),
          budget_defaults: {{ max_requests: maxReq, max_tokens: 50000, max_estimated_cost_usd: 0 }},
        }}),
      }});
      const run = await api('/api/v1/runs', {{
        method: 'POST',
        body: JSON.stringify({{
          engagement_id: engId,
          authorization_id: auth.id,
          target_id: tgtId,
          profile_id: profId,
          require_validation: true,
        }}),
      }});
      const out = document.getElementById('run-out');
      out.style.display = 'block';
      out.textContent = JSON.stringify(run, null, 2);
      toast('Run finished with status: ' + run.status);
      await loadWorkspace();
    }} catch (err) {{ toast(err.message, false); }}
  }});

  document.getElementById('correlate-btn').addEventListener('click', async () => {{
    try {{
      const engId = document.getElementById('cor-eng').value;
      const res = await api('/api/v1/findings/correlate', {{ method: 'POST', body: JSON.stringify({{ engagement_id: engId }}) }});
      toast('Correlation complete: ' + res.findings_created + ' new, ' + res.total_active_findings + ' active.');
      await loadWorkspace();
    }} catch (err) {{ toast(err.message, false); }}
  }});
  document.getElementById('refresh-findings-btn').addEventListener('click', loadWorkspace);
  document.getElementById('refresh-runs-btn').addEventListener('click', loadWorkspace);

  document.getElementById('submit-review-btn').addEventListener('click', async () => {{
    try {{
      const fid = document.getElementById('rev-fid').value.trim();
      const res = await api('/api/v1/findings/' + encodeURIComponent(fid) + '/review', {{
        method: 'POST',
        body: JSON.stringify({{
          decision: document.getElementById('rev-decision').value,
          rationale: document.getElementById('rev-rationale').value.trim(),
        }}),
      }});
      toast('Review saved: ' + res.epistemic_stage + (res.dual_review_pending ? ' (Dual review pending)' : ''));
      await loadWorkspace();
    }} catch (err) {{ toast(err.message, false); }}
  }});

  document.getElementById('override-risk-btn').addEventListener('click', async () => {{
    try {{
      const fid = document.getElementById('rev-fid').value.trim();
      await api('/api/v1/findings/' + encodeURIComponent(fid) + '/risk/override', {{
        method: 'POST',
        body: JSON.stringify({{
          override_rating: document.getElementById('ovr-rating').value,
          reason: document.getElementById('rev-rationale').value.trim(),
        }}),
      }});
      toast('Risk override applied (baseline preserved).');
      await loadWorkspace();
    }} catch (err) {{ toast(err.message, false); }}
  }});

  document.querySelectorAll('[data-fmt]').forEach(btn => {{
    btn.addEventListener('click', async () => {{
      try {{
        const engId = document.getElementById('rep-eng').value;
        const isFinal = document.getElementById('rep-final').value === 'true';
        const res = await api('/api/v1/reports', {{
          method: 'POST',
          body: JSON.stringify({{ engagement_id: engId, format: btn.dataset.fmt, is_final: isFinal }}),
        }});
        toast('Generated ' + res.format.toUpperCase() + ' report (' + res.filename + ')');
        await loadWorkspace();
      }} catch (err) {{ toast(err.message, false); }}
    }});
  }});

  document.getElementById('verify-audit-btn').addEventListener('click', async () => {{
    try {{
      const res = await api('/api/v1/audit/verify');
      const out = document.getElementById('sec-out');
      out.style.display = 'block';
      out.textContent = JSON.stringify(res, null, 2);
      toast('Audit chain valid: ' + res.valid, res.valid);
    }} catch (err) {{ toast(err.message, false); }}
  }});
  document.getElementById('verify-vault-btn').addEventListener('click', async () => {{
    try {{
      const res = await api('/api/v1/evidence/verify');
      const out = document.getElementById('sec-out');
      out.style.display = 'block';
      out.textContent = JSON.stringify(res, null, 2);
      toast('Evidence vault valid: ' + res.valid, res.valid);
    }} catch (err) {{ toast(err.message, false); }}
  }});

  if (getToken()) {{ loadWorkspace(); }}
}})();
</script>
</body>
</html>
"""
