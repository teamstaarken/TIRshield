"""Optional FastAPI read-only local assessment coverage dashboard."""

from __future__ import annotations

from collections import Counter

from jinja2 import Environment, select_autoescape

from tirfirewall.core.config import AppConfig
from tirfirewall.database.connection import connect_db
from tirfirewall.database.repository import TIRRepository

_DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>TIRfirewall Dashboard — Staarken Infosec</title>
<style>
body { font-family: -apple-system, Segoe UI, sans-serif; margin: 0; background: #F1F5F9; color: #0F172A; }
header { background: #0F2B46; color: #FFFFFF; padding: 18px 32px; display: flex; justify-content: space-between; align-items: center; }
main { max-width: 1200px; margin: 24px auto; padding: 0 24px; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 14px; margin-bottom: 24px; }
.card { background: #FFFFFF; border-radius: 8px; padding: 16px; border: 1px solid #E2E8F0; }
.card .num { font-size: 2rem; font-weight: 700; color: #0F2B46; }
table { width: 100%; border-collapse: collapse; background: #FFFFFF; border-radius: 8px; overflow: hidden; border: 1px solid #E2E8F0; }
th, td { padding: 10px 12px; border-bottom: 1px solid #E2E8F0; text-align: left; font-size: 13px; }
th { background: #F8FAFC; color: #334155; }
.pill { padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; }
.Critical { background: #FEE2E2; color: #991B1B; }
.High { background: #FFEDD5; color: #9A3412; }
.Medium { background: #FEF9C3; color: #854D0E; }
.Low { background: #DBEAFE; color: #1E40AF; }
.Informational { background: #E2E8F0; color: #334155; }
</style>
</head>
<body>
<header>
  <div><strong>TIRfirewall v1.0.0</strong> · Read-Only Coverage Dashboard</div>
  <div style="font-size:12px;opacity:.85">Staarken Infosec TIR Ecosystem</div>
</header>
<main>
  <div class="grid">
    <div class="card"><div class="num">{{ stats.engagements }}</div><div>Engagements</div></div>
    <div class="card"><div class="num">{{ stats.assets }}</div><div>Firewalls Assessed</div></div>
    <div class="card"><div class="num" style="color:#DC2626">{{ stats.critical }}</div><div>Critical Findings</div></div>
    <div class="card"><div class="num" style="color:#EA580C">{{ stats.high }}</div><div>High Findings</div></div>
    <div class="card"><div class="num">{{ stats.avg_cis }}</div><div>Avg CIS Compliance</div></div>
    <div class="card"><div class="num">{{ stats.open_remediation }}</div><div>Open Remediations</div></div>
    <div class="card"><div class="num">{{ stats.retests }}</div><div>Retest Runs</div></div>
  </div>
  <h2>Vendor Distribution</h2>
  <p>{% for v, c in stats.vendors.items() %}<strong>{{ v }}</strong>: {{ c }} &nbsp; {% else %}No assets assessed yet.{% endfor %}</p>
  <h2>Recent Assessments</h2>
  <table>
    <tr><th>Assessment ID</th><th>Asset ID</th><th>Engagement</th><th>Risk</th><th>Score</th><th>CIS %</th><th>Findings</th><th>Date</th></tr>
    {% for a in assessments %}
    <tr>
      <td><code>{{ a.assessment_id }}</code></td>
      <td>{{ a.asset_id }}</td>
      <td>{{ a.engagement_id }}</td>
      <td><span class="pill {{ a.overall_risk_rating }}">{{ a.overall_risk_rating }}</span></td>
      <td>{{ a.overall_risk_score }}</td>
      <td>{{ a.cis_compliance_percent if a.cis_compliance_percent is not none else 'N/A' }}</td>
      <td>{{ a.total_findings }} (C:{{ a.critical_count }} H:{{ a.high_count }} M:{{ a.medium_count }})</td>
      <td>{{ a.assessed_at[:19] }}</td>
    </tr>
    {% else %}
    <tr><td colspan="8">No assessments stored in workspace yet. Run <code>tirfirewall assess &lt;config&gt;</code>.</td></tr>
    {% endfor %}
  </table>
</main>
</body>
</html>"""


def create_dashboard_app(config: AppConfig | None = None, require_token: bool = True):
    """Build optional FastAPI read-only local dashboard application.

    Security invariant (S-05): refuses to initialize without `TIRFIREWALL_DASHBOARD_TOKEN`.
    """
    import hmac
    import os

    from fastapi import FastAPI
    from fastapi.responses import HTMLResponse, JSONResponse

    required_token = os.environ.get("TIRFIREWALL_DASHBOARD_TOKEN", "").strip()
    if require_token and not required_token:
        raise RuntimeError(
            "Dashboard refused to start: TIRFIREWALL_DASHBOARD_TOKEN must be set (minimum 16 chars recommended)."
        )

    cfg = config or AppConfig()
    cfg.ensure_dirs()
    app = FastAPI(title="TIRfirewall Dashboard (Read-Only)", docs_url=None, redoc_url=None)
    env = Environment(autoescape=select_autoescape(["html", "xml"]))
    tpl = env.from_string(_DASHBOARD_HTML)

    def _collect() -> dict:
        conn = connect_db(cfg.db_path)
        try:
            repo = TIRRepository(conn)
            engs = repo.list_engagements()
            assets = repo.list_assets()
            asms = repo.list_assessments()
            retests = repo.list_retests()
            findings = repo.list_findings()
            vendors = Counter(a["vendor"] for a in assets)
            cis_vals = [a["cis_compliance_percent"] for a in asms if a["cis_compliance_percent"] is not None]
            avg_cis = f"{round(sum(cis_vals) / len(cis_vals), 1)}%" if cis_vals else "N/A"
            stats = {
                "engagements": len(engs),
                "assets": len(assets),
                "critical": sum(1 for f in findings if f.severity.value == "Critical"),
                "high": sum(1 for f in findings if f.severity.value == "High"),
                "avg_cis": avg_cis,
                "open_remediation": sum(1 for f in findings if f.status.value not in ("Closed", "False Positive", "Not Applicable")),
                "retests": len(retests),
                "vendors": dict(vendors),
            }
            return {"stats": stats, "assessments": asms, "engagements": engs}
        finally:
            conn.close()

    @app.middleware("http")
    async def _security_headers(request, call_next):
        # Mandatory Bearer token authentication (S-05)
        if required_token:
            auth = request.headers.get("authorization", "")
            expected = f"Bearer {required_token}"
            if not hmac.compare_digest(auth, expected):
                return JSONResponse({"detail": "Unauthorized"}, status_code=401)
        # CSRF / cross-origin guard for non-safe methods (all endpoints are read-only GET anyway)
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            return JSONResponse({"detail": "Read-only dashboard: method not allowed"}, status_code=405)
        origin = request.headers.get("origin")
        if origin and not any(origin.startswith(p) for p in ("http://127.0.0.1", "http://localhost", "https://127.0.0.1", "https://localhost")):
            return JSONResponse({"detail": "Cross-origin request blocked"}, status_code=403)
        resp = await call_next(request)
        resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'unsafe-inline'; script-src 'none'; frame-ancestors 'none'"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.get("/", response_class=HTMLResponse)
    def index():
        data = _collect()
        return HTMLResponse(tpl.render(**data))

    @app.get("/api/summary", response_class=JSONResponse)
    def api_summary():
        return JSONResponse(_collect()["stats"])

    @app.get("/api/assessments", response_class=JSONResponse)
    def api_assessments():
        return JSONResponse(_collect()["assessments"])

    return app
