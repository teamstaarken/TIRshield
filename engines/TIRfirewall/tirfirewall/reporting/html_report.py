"""Self-contained executive & technical HTML report renderer (Jinja2 autoescaped)."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from jinja2 import Environment, select_autoescape

from tirfirewall.core.config import BrandingConfig
from tirfirewall.core.finding import AssetAssessmentResult

_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{{ brand.product_name }} Assessment Report — {{ brand.client_name }}</title>
<style>
body { font-family: -apple-system, Segoe UI, Roboto, sans-serif; color: #1E293B; background: #F1F5F9; margin: 0; padding: 24px; line-height: 1.5; }
.container { max-width: 1180px; margin: auto; background: #FFFFFF; border-radius: 10px; box-shadow: 0 4px 20px rgba(15,43,70,0.08); overflow: hidden; }
.cover { background: linear-gradient(135deg, {{ brand.primary_color_hex }} 0%, #1E3A5F 100%); color: #FFFFFF; padding: 48px 40px; }
.cover h1 { margin: 8px 0 4px; font-size: 2rem; }
.badge { display: inline-block; padding: 3px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; }
.sev-Critical { background: #FEE2E2; color: #991B1B; }
.sev-High { background: #FFEDD5; color: #9A3412; }
.sev-Medium { background: #FEF9C3; color: #854D0E; }
.sev-Low { background: #DBEAFE; color: #1E40AF; }
.sev-Informational { background: #E2E8F0; color: #334155; }
.section { padding: 28px 40px; border-top: 1px solid #E2E8F0; }
h2 { color: {{ brand.primary_color_hex }}; margin-top: 0; }
.kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 12px; }
.kpi { background: #F8FAFC; border: 1px solid #E2E8F0; border-radius: 8px; padding: 14px; text-align: center; }
.kpi .val { font-size: 1.8rem; font-weight: 700; color: {{ brand.primary_color_hex }}; }
table { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 13px; }
th, td { border: 1px solid #CBD5E1; padding: 8px 10px; text-align: left; vertical-align: top; }
th { background: #F1F5F9; color: #0F2B46; }
pre { background: #0F172A; color: #E2E8F0; padding: 10px 12px; border-radius: 6px; overflow-x: auto; font-size: 12px; white-space: pre-wrap; }
.finding-card { border: 1px solid #CBD5E1; border-left: 5px solid #0F2B46; border-radius: 6px; padding: 14px 16px; margin-bottom: 14px; }
.finding-Critical { border-left-color: #DC2626; }
.finding-High { border-left-color: #EA580C; }
.finding-Medium { border-left-color: #CA8A04; }
.note { background: #EFF6FF; border-left: 4px solid #2563EB; padding: 10px 14px; font-size: 13px; }
</style>
</head>
<body>
<div class="container">
  <div class="cover">
    <div style="letter-spacing:1.5px;font-size:12px;opacity:.85">{{ brand.provider_name }} · {{ brand.ecosystem_name }} · {{ brand.classification }}</div>
    <h1>{{ brand.product_name }} v{{ brand.product_version }} Security Assessment</h1>
    <div>Client: <strong>{{ brand.client_name }}</strong> | Generated: {{ generated_at }}</div>
  </div>
  <div class="section">
    <h2>Executive Summary <span style="font-size:12px;font-weight:400;color:#64748B">(View: {{ report_view }})</span></h2>
    <div class="kpis">
      <div class="kpi"><div class="val">{{ results|length }}</div><div>Assets Assessed</div></div>
      <div class="kpi"><div class="val">{{ totals.total }}</div><div>Findings (Deduped)</div></div>
      <div class="kpi"><div class="val" style="color:#DC2626">{{ totals.critical }}</div><div>Critical</div></div>
      <div class="kpi"><div class="val" style="color:#EA580C">{{ totals.high }}</div><div>High</div></div>
      <div class="kpi"><div class="val" style="color:#CA8A04">{{ totals.medium }}</div><div>Medium</div></div>
      <div class="kpi"><div class="val">{{ totals.corr }}</div><div>Correlated Chains*</div></div>
    </div>
    <p style="font-size:12px;color:#64748B;margin-top:8px">*Correlated attack-exposure chains link existing findings and do NOT inflate the total finding count.</p>
    <p style="font-size:12px;color:#334155"><strong>CVE Intel Data Date:</strong> {{ intel_info.data_date if intel_info else 'Offline reference catalog' }}{% if intel_info and intel_info.stale %} <span class="badge sev-High">STALE &gt;30d</span>{% endif %} | <strong>Failed / Unassessed Assets:</strong> {{ failed_assets|length }}</p>
    {% if failed_assets %}
    <div class="finding-card finding-High">
      <strong>WARNING — Failed / Skipped Assets (S-06 Transparency)</strong>
      <ul>{% for fa in failed_assets %}<li><code>{{ fa.file }}</code>: {{ fa.error }}</li>{% endfor %}</ul>
    </div>
    {% endif %}
  </div>
  <div class="section">
    <h2>Firewall Inventory</h2>
    <table>
      <tr><th>Hostname</th><th>Vendor / Platform</th><th>Firmware</th><th>Profile</th><th>Risk</th><th>CIS %</th><th>Rules</th><th>SHA-256</th></tr>
      {% for r in results %}
      <tr>
        <td><strong>{{ r.hostname }}</strong></td>
        <td>{{ r.vendor }} / {{ r.platform }}</td>
        <td>{{ r.firmware_version or 'Unknown' }}</td>
        <td>{{ r.assessment_profile }}</td>
        <td><span class="badge sev-{{ r.summary.overall_risk_rating.value }}">{{ r.summary.overall_risk_rating.value }} ({{ r.summary.overall_risk_score }})</span></td>
        <td>{{ r.summary.cis_compliance_percent if r.summary.cis_compliance_percent is not none else 'N/A' }}</td>
        <td>{{ r.summary.rules_analyzed }}</td>
        <td style="font-family:monospace;font-size:11px">{{ r.raw_sha256[:16] }}…</td>
      </tr>
      {% endfor %}
    </table>
  </div>
  {% for r in results %}
  <div class="section">
    <h2>Asset Detail: {{ r.hostname }} ({{ r.vendor }} {{ r.platform }})</h2>
    <div class="note">{{ r.siem_delivery_note }}</div>
    {% if r.segmentation_svg %}
      <h3>Network Segmentation Map</h3>
      <div>{{ r.segmentation_svg | safe }}</div>
    {% endif %}
    {% if r.correlated_exposures %}
      <h3>Correlated Attack-Exposure Chains</h3>
      {% for c in r.correlated_exposures %}
      <div class="finding-card finding-{{ c.combined_severity.value }}">
        <strong>{{ c.correlation_id }}: {{ c.title }}</strong> <span class="badge sev-{{ c.combined_severity.value }}">{{ c.combined_severity.value }}</span>
        <p>{{ c.narrative }} <em>Members: {{ c.member_finding_ids | join(', ') }}</em></p>
        <p><strong>Priority Action:</strong> {{ c.priority_action }}</p>
      </div>
      {% endfor %}
    {% endif %}
    {% if report_view in ('full', 'technical', 'assessor') %}
    <h3>Detailed Technical Findings ({{ r.findings|length }})</h3>
    {% for f in r.findings %}
    <div class="finding-card finding-{{ f.severity.value }}">
      <div><strong>{{ f.finding_id }} ({{ f.check_id }}): {{ f.title }}</strong> <span class="badge sev-{{ f.severity.value }}">{{ f.severity.value }}</span></div>
      <div style="font-size:12px;color:#475569;margin:4px 0">
        {% if f.cvss_score is not none %}CVSS: {{ f.cvss_score }} ({{ f.cvss_vector }}) | {% else %}Internal Risk: {{ f.internal_risk.score if f.internal_risk else 'N/A' }}/100 (non-CVSS) | {% endif %}
        CWE: {{ f.cwe or 'N/A' }} | CVE: {{ f.cve or 'N/A' }} | Status: {{ f.status.value }} | Priority: {{ f.remediation_priority }}
      </div>
      <p><strong>Observation:</strong> {{ f.observation }}</p>
      <pre>{{ f.technical_evidence }}</pre>
      <p><strong>Security Impact:</strong> {{ f.security_impact }}</p>
      <p><strong>Business Impact:</strong> {{ f.business_impact }}</p>
      <p><strong>Recommendation:</strong> {{ f.recommendation }}</p>
    </div>
    {% endfor %}
    {% endif %}
    {% if r.attack_paths %}
      <h3>Attack-Path Analysis (Theoretical / Routing-Constrained)</h3>
      <table>
        <tr><th>ID</th><th>Severity</th><th>Path</th><th>Rules</th><th>Confidence</th></tr>
        {% for p in r.attack_paths %}
        <tr><td>{{ p.path_id }}</td><td><span class="badge sev-{{ p.severity.value }}">{{ p.severity.value }}</span></td><td>{{ p.hops | join(' → ') }}</td><td>{{ p.via_rules | join(', ') }}</td><td>{{ p.confidence.value }}</td></tr>
        {% endfor %}
      </table>
    {% endif %}
    {% if r.readiness_report %}
      <p style="font-size:13px"><strong>Readiness:</strong> {{ r.readiness_report.readiness_status }} ({{ r.readiness_report.completeness_percent }}%) | <strong>Parser Confidence:</strong> {{ r.parser_coverage.get('parser_confidence_percent', 'N/A') }}% | <strong>Unresolved Refs:</strong> {{ r.readiness_report.unresolved_references|length }} | <strong>Quality Gate:</strong> {{ 'PASSED' if r.quality_gate and r.quality_gate.passed else 'CHECK' }}{% if r.hygiene_summary %} | <strong>Unused Objs:</strong> {{ r.hygiene_summary.get('unused_address_objects', 0) + r.hygiene_summary.get('unused_service_objects', 0) }} | <strong>Mergeable Rules:</strong> {{ r.hygiene_summary.get('mergeable_rule_pairs', 0) }}{% endif %}</p>
    {% endif %}
    {% if r.recovery_readiness %}
      <p style="font-size:12px;color:#475569"><strong>Recovery Readiness:</strong> {{ r.recovery_readiness.readiness_rating }} ({{ r.recovery_readiness.score }}/100) — {{ r.recovery_readiness.verification_disclaimer }}</p>
    {% endif %}
    {% if r.benchmark_coverage %}
      <p style="font-size:12px;color:#475569"><strong>Benchmark Coverage:</strong> {{ r.benchmark_coverage.evaluated_controls }}/{{ r.benchmark_coverage.applicable_controls }} evaluated ({{ r.benchmark_coverage.evaluation_coverage_percent }}%){% if r.benchmark_coverage.warning %} — <strong>{{ r.benchmark_coverage.warning }}</strong>{% endif %}</p>
    {% endif %}
    {% if r.vpn_exposure_matrix %}
      <h3>Remote-Access VPN Exposure Matrix</h3>
      <table>
        <tr><th>Tunnel</th><th>Groups</th><th>Reachable Networks</th><th>MFA</th><th>Risk</th></tr>
        {% for vm in r.vpn_exposure_matrix %}
        <tr><td>{{ vm.tunnel_name }}</td><td>{{ vm.user_groups|join(', ') }}</td><td>{{ vm.reachable_networks|join(', ') }}</td><td>{{ vm.mfa_enabled }}</td><td><span class="badge sev-{{ vm.risk_level.value }}">{{ vm.risk_level.value }}</span></td></tr>
        {% endfor %}
      </table>
    {% endif %}
    {% if r.controls and report_view in ('full', 'compliance', 'assessor') %}
      <h3>CIS-Aligned Benchmark Compliance</h3>
      <table>
        <tr><th>Control</th><th>Title</th><th>Status</th><th>Basis</th><th>Severity</th><th>Evidence / Reason</th></tr>
        {% for c in r.controls %}
        <tr><td>{{ c.control_id }}</td><td>{{ c.title }}</td><td><strong>{{ c.status.value }}</strong></td><td>{{ c.evaluation_basis }}</td><td>{{ c.severity.value }}</td><td>{{ c.evidence_summary or c.reason }}</td></tr>
        {% endfor %}
      </table>
    {% endif %}
  </div>
  {% endfor %}
</div>
</body>
</html>"""


def export_html(
    results: list[AssetAssessmentResult],
    output_path: Path,
    branding: BrandingConfig | None = None,
    failed_assets: list[dict[str, str]] | None = None,
    intel_info: dict[str, object] | None = None,
    report_view: str = "full",
) -> Path:
    allowed_views = {"full", "executive", "technical", "compliance", "assessor"}
    view = report_view.strip().lower()
    if view not in allowed_views:
        raise ValueError(f"Unsupported report view '{report_view}'. Expected one of: {sorted(allowed_views)}")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    brand = branding or BrandingConfig()
    env = Environment(autoescape=select_autoescape(["html", "xml"]))
    tpl = env.from_string(_HTML_TEMPLATE)
    totals = {
        "total": sum(r.summary.total_findings for r in results),
        "critical": sum(r.summary.critical for r in results),
        "high": sum(r.summary.high for r in results),
        "medium": sum(r.summary.medium for r in results),
        "corr": sum(r.summary.correlated_exposure_count for r in results),
    }
    html = tpl.render(
        brand=brand,
        results=results,
        totals=totals,
        failed_assets=failed_assets or [],
        intel_info=intel_info,
        report_view=view,
        generated_at=datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
    )
    output_path.write_text(html, encoding="utf-8")
    return output_path
