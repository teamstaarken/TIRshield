"""Offline HTML, WeasyPrint PDF, and Analyst Excel Checklist generator for TIRweb v1.0.0 docs."""

from __future__ import annotations

import base64
import html
import re
from pathlib import Path
from typing import Any

import weasyprint  # type: ignore[import-untyped]
from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

from tirweb import APP_NAME, RELEASE_TYPE, __version__

ROOT = Path(__file__).resolve().parent.parent.parent
DOCS = ROOT / "docs"
SCREENSHOTS = DOCS / "09_Screenshots"

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>{title} — {app} v{version}</title>
<style>
  @page {{
    size: A4;
    margin: 16mm 14mm 18mm 14mm;
    @bottom-left {{
      content: "{app} v{version} ({release_type}) — End-User Documentation";
      font-size: 8.5pt;
      color: #64748b;
    }}
    @bottom-right {{
      content: "Page " counter(page) " of " counter(pages);
      font-size: 8.5pt;
      color: #64748b;
    }}
  }}
  :root {{
    --bg: #f8fafc;
    --surface: #ffffff;
    --ink: #0f172a;
    --muted: #475569;
    --accent: #1e3a8a;
    --accent-soft: #eff6ff;
    --border: #cbd5e1;
    --code-bg: #0f172a;
    --code-fg: #e2e8f0;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif;
    color: var(--ink);
    background: var(--bg);
    margin: 0;
    line-height: 1.55;
    font-size: 14px;
  }}
  .topbar {{
    background: linear-gradient(135deg, #0f172a 0%, #1e3a8a 100%);
    color: #fff;
    padding: 18px 28px;
    border-bottom: 3px solid #3b82f6;
  }}
  .topbar .badge {{
    display: inline-block;
    background: rgba(255,255,255,0.16);
    padding: 2px 10px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 600;
    margin-bottom: 6px;
  }}
  .topbar h1 {{
    margin: 0;
    font-size: 22px;
    font-weight: 700;
    color: #fff;
    border: none;
  }}
  .layout {{
    display: grid;
    grid-template-columns: 270px 1fr;
    gap: 24px;
    max-width: 1320px;
    margin: 0 auto;
    padding: 24px 20px;
  }}
  .sidebar {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 14px 16px;
    height: fit-content;
    position: sticky;
    top: 16px;
    max-height: calc(100vh - 40px);
    overflow-y: auto;
  }}
  .sidebar h3 {{
    margin: 0 0 10px 0;
    font-size: 12px;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--muted);
  }}
  .sidebar ul {{
    list-style: none;
    padding: 0;
    margin: 0;
  }}
  .sidebar li {{
    margin: 4px 0;
    font-size: 12.5px;
  }}
  .sidebar li.lvl-3 {{
    padding-left: 14px;
    font-size: 12px;
  }}
  .sidebar a {{
    color: #1e40af;
    text-decoration: none;
  }}
  .sidebar a:hover {{ text-decoration: underline; }}
  .content {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 28px 34px;
    min-width: 0;
  }}
  h1 {{ font-size: 24px; color: var(--accent); border-bottom: 2px solid var(--border); padding-bottom: 8px; margin-top: 0; }}
  h2 {{ font-size: 19px; color: var(--accent); border-bottom: 1px solid #e2e8f0; padding-bottom: 5px; margin-top: 28px; page-break-after: avoid; }}
  h3 {{ font-size: 15.5px; color: #0f172a; margin-top: 18px; page-break-after: avoid; }}
  h4 {{ font-size: 14px; color: #334155; margin-top: 14px; }}
  p {{ margin: 8px 0 12px 0; }}
  ul, ol {{ margin: 6px 0 14px 0; padding-left: 22px; }}
  li {{ margin: 4px 0; }}
  code {{
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    background: #f1f5f9;
    color: #0f172a;
    padding: 1px 5px;
    border-radius: 4px;
    font-size: 12.5px;
  }}
  pre {{
    background: var(--code-bg);
    color: var(--code-fg);
    padding: 12px 14px;
    border-radius: 6px;
    overflow-x: auto;
    font-size: 12px;
    line-height: 1.45;
    white-space: pre-wrap;
    word-break: break-word;
    page-break-inside: avoid;
  }}
  pre code {{
    background: transparent;
    color: inherit;
    padding: 0;
    font-size: inherit;
  }}
  table {{
    width: 100%;
    border-collapse: collapse;
    margin: 12px 0 18px 0;
    font-size: 12.5px;
    page-break-inside: avoid;
  }}
  th, td {{
    border: 1px solid var(--border);
    padding: 7px 9px;
    text-align: left;
    vertical-align: top;
  }}
  th {{
    background: var(--accent-soft);
    color: var(--accent);
    font-weight: 700;
  }}
  tr:nth-child(even) td {{ background: #f8fafc; }}
  blockquote {{
    border-left: 4px solid #3b82f6;
    background: #eff6ff;
    margin: 12px 0;
    padding: 10px 14px;
    border-radius: 0 6px 6px 0;
    color: #1e3a8a;
  }}
  figure {{
    margin: 14px 0;
    padding: 10px;
    border: 1px solid var(--border);
    border-radius: 6px;
    background: #f8fafc;
    text-align: center;
    page-break-inside: avoid;
  }}
  figure img {{
    max-width: 100%;
    height: auto;
    border: 1px solid #cbd5e1;
    border-radius: 4px;
  }}
  figcaption {{
    font-size: 12px;
    color: var(--muted);
    margin-top: 6px;
    font-style: italic;
  }}
  hr {{ border: none; border-top: 1px solid var(--border); margin: 22px 0; }}
  @media (max-width: 960px) {{
    .layout {{ grid-template-columns: 1fr; }}
    .sidebar {{ position: static; max-height: none; }}
  }}
  @media print {{
    body {{ background: #fff; font-size: 10.5pt; }}
    .layout {{ display: block; padding: 0; max-width: 100%; }}
    .sidebar {{ display: none; }}
    .content {{ border: none; padding: 8px 0; }}
    .topbar {{ border-radius: 0; margin-bottom: 14px; }}
  }}
</style>
</head>
<body>
  <header class="topbar">
    <div class="badge">{app} &middot; Version {version} ({release_type})</div>
    <h1>{title}</h1>
  </header>
  <div class="layout">
    <nav class="sidebar">
      <h3>Contents</h3>
      <ul>
        {toc_html}
      </ul>
    </nav>
    <main class="content">
      {body_html}
    </main>
  </div>
</body>
</html>
"""


def _slugify(text: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return slug or "section"


def _embed_image(md_source_dir: Path, src: str) -> str:
    rel_clean = src.split("?", 1)[0]
    for candidate in (
        (md_source_dir / rel_clean).resolve(),
        (ROOT / rel_clean.lstrip("./")).resolve(),
        SCREENSHOTS / Path(rel_clean).name,
    ):
        if candidate.is_file():
            raw = candidate.read_bytes()
            b64 = base64.b64encode(raw).decode("ascii")
            ext = candidate.suffix.lower().lstrip(".") or "png"
            return f"data:image/{ext};base64,{b64}"
    return html.escape(src, quote=True)


def _format_inline(text: str, md_source_dir: Path) -> str:
    tokens: list[str] = []

    def _hold(snippet: str) -> str:
        idx = len(tokens)
        tokens.append(snippet)
        return f"\x00TOK{idx}\x00"

    # Images: ![alt](src)
    def _img_sub(m: re.Match[str]) -> str:
        alt = html.escape(m.group(1))
        uri = _embed_image(md_source_dir, m.group(2))
        return _hold(f'<figure><img src="{uri}" alt="{alt}" /><figcaption>{alt}</figcaption></figure>')

    text = re.sub(r"!\[([^\]]*)\]\(([^)]+)\)", _img_sub, text)

    # Inline code: `code`
    text = re.sub(
        r"`([^`]+)`",
        lambda m: _hold(f"<code>{html.escape(m.group(1))}</code>"),
        text,
    )

    # Links: [label](url)
    def _link_sub(m: re.Match[str]) -> str:
        lbl = html.escape(m.group(1))
        href = html.escape(m.group(2), quote=True)
        return _hold(f'<a href="{href}">{lbl}</a>')

    text = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", _link_sub, text)

    escaped = html.escape(text)
    escaped = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", escaped)
    escaped = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"<em>\1</em>", escaped)

    for idx, val in enumerate(tokens):
        escaped = escaped.replace(f"\x00TOK{idx}\x00", val)
    return escaped


def markdown_to_html(md_text: str, md_source_dir: Path, title: str) -> str:
    """Render Markdown to offline HTML with TOC and base64-embedded screenshots."""
    lines = md_text.splitlines()
    out: list[str] = []
    toc: list[tuple[int, str, str]] = []
    i = 0

    while i < len(lines):
        line = lines[i]
        stripped = line.strip()

        # Fenced code blocks
        if stripped.startswith("```"):
            lang = stripped[3:].strip()
            code_lines: list[str] = []
            i += 1
            while i < len(lines) and not lines[i].strip().startswith("```"):
                code_lines.append(lines[i])
                i += 1
            cls = f' class="language-{html.escape(lang)}"' if lang else ""
            out.append(f"<pre><code{cls}>{html.escape(chr(10).join(code_lines))}</code></pre>")
            i += 1
            continue

        # Headings
        hm = re.match(r"^(#{1,4})\s+(.+)$", stripped)
        if hm:
            lvl = len(hm.group(1))
            raw_title = hm.group(2).strip()
            slug = _slugify(raw_title)
            if lvl in (2, 3):
                toc.append((lvl, slug, raw_title))
            out.append(f'<h{lvl} id="{slug}">{_format_inline(raw_title, md_source_dir)}</h{lvl}>')
            i += 1
            continue

        # Horizontal rule
        if stripped in ("---", "***", "___"):
            out.append("<hr />")
            i += 1
            continue

        # Pipe tables
        if "|" in stripped and i + 1 < len(lines) and re.match(r"^\|?[\s:|-]+\|[\s:|-]*$", lines[i + 1].strip()):
            hdr_cells = [c.strip() for c in stripped.strip("|").split("|")]
            i += 2
            rows_html: list[str] = []
            while i < len(lines) and "|" in lines[i] and lines[i].strip():
                row_cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                tds = "".join(f"<td>{_format_inline(c, md_source_dir)}</td>" for c in row_cells)
                rows_html.append(f"<tr>{tds}</tr>")
                i += 1
            ths = "".join(f"<th>{_format_inline(c, md_source_dir)}</th>" for c in hdr_cells)
            out.append(f"<table><thead><tr>{ths}</tr></thead><tbody>{''.join(rows_html)}</tbody></table>")
            continue

        # Blockquote
        if stripped.startswith(">"):
            bq_lines: list[str] = []
            while i < len(lines) and lines[i].strip().startswith(">"):
                bq_lines.append(lines[i].strip()[1:].lstrip())
                i += 1
            out.append(f"<blockquote>{_format_inline(' '.join(bq_lines), md_source_dir)}</blockquote>")
            continue

        # Unordered or ordered lists
        ul_m = re.match(r"^[-*]\s+(.+)$", stripped)
        ol_m = re.match(r"^\d+\.\s+(.+)$", stripped)
        if ul_m or ol_m:
            tag = "ul" if ul_m else "ol"
            items: list[str] = []
            pat = r"^[-*]\s+(.+)$" if ul_m else r"^\d+\.\s+(.+)$"
            while i < len(lines):
                st = lines[i].strip()
                m = re.match(pat, st)
                if m:
                    items.append(f"<li>{_format_inline(m.group(1), md_source_dir)}</li>")
                    i += 1
                elif lines[i].startswith(("  ", "\t")) and items:
                    items[-1] = items[-1][:-5] + " " + _format_inline(st, md_source_dir) + "</li>"
                    i += 1
                else:
                    break
            out.append(f"<{tag}>{''.join(items)}</{tag}>")
            continue

        # Blank line
        if not stripped:
            i += 1
            continue

        # Paragraph
        para_lines: list[str] = []
        while i < len(lines):
            st = lines[i].strip()
            if (
                not st
                or st.startswith(("#", "```", ">", "---", "- ", "* "))
                or re.match(r"^\d+\.\s+", st)
            ):
                break
            if st.startswith("!"):
                if not para_lines:
                    out.append(_format_inline(st, md_source_dir))
                    i += 1
                break
            para_lines.append(st)
            i += 1
        if para_lines:
            out.append(f"<p>{_format_inline(' '.join(para_lines), md_source_dir)}</p>")

    toc_html = "\n".join(
        f'<li class="lvl-{lvl}"><a href="#{slug}">{html.escape(label)}</a></li>'
        for lvl, slug, label in toc
    )
    return HTML_TEMPLATE.format(
        title=html.escape(title),
        app=APP_NAME,
        version=__version__,
        release_type=RELEASE_TYPE,
        toc_html=toc_html,
        body_html="\n".join(out),
    )


def render_doc(md_path: Path, html_path: Path, title: str, pdf_path: Path | None = None) -> None:
    """Compile Markdown source -> offline HTML and optional WeasyPrint PDF."""
    md_text = md_path.read_text(encoding="utf-8")
    rendered = markdown_to_html(md_text, md_path.parent, title)
    html_path.parent.mkdir(parents=True, exist_ok=True)
    html_path.write_text(rendered, encoding="utf-8")
    if pdf_path is not None:
        pdf_path.parent.mkdir(parents=True, exist_ok=True)
        weasyprint.HTML(string=rendered, base_url=str(html_path.parent)).write_pdf(str(pdf_path))


def _style_sheet(ws: Any, col_widths: dict[int, int]) -> None:
    header_fill = PatternFill("solid", fgColor="1E3A8A")
    header_font = Font(bold=True, color="FFFFFF", size=11)
    thin = Side(style="thin", color="CBD5E1")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)

    for cell in ws[1]:
        cell.fill = header_fill
        cell.font = header_font
        cell.alignment = Alignment(horizontal="left", vertical="center", wrap_text=True)
        cell.border = border
    ws.row_dimensions[1].height = 24
    ws.freeze_panes = "A2"

    for row in ws.iter_rows(min_row=2):
        for cell in row:
            cell.alignment = Alignment(vertical="top", wrap_text=True)
            cell.border = border

    for idx, width in col_widths.items():
        ws.column_dimensions[get_column_letter(idx)].width = width


def build_analyst_checklist_xlsx(out_path: Path) -> None:
    """Generate structured Analyst Execution Checklist Workbook (.xlsx)."""
    wb = Workbook()

    ws_overview = wb.active
    assert ws_overview is not None
    ws_overview.title = "Overview & Modes"
    ws_overview.append(["Field / Control", "Official Value / Definition", "Operational Rule"])
    overview_rows = [
        ["Product", APP_NAME, "Consolidated Web & API Security Assessment Platform"],
        ["Version / Release", f"{__version__} ({RELEASE_TYPE})", "Authoritative First Production Release"],
        ["Mode 1: passive", "Zero active payloads; header/spec/HAR metadata checks", "Default automatic fallback for production if unconfirmed"],
        ["Mode 2: safe_active", "Non-destructive HTTPx probes, BOLA/BFLA, JWT, CORS, GraphQL", "Recommended baseline for staging/UAT assessments"],
        ["Mode 3: comprehensive", "Full fuzzing, WebSocket burst, workflow abuse probes", "Execute strictly on staging/UAT or authorized change window"],
        ["Mode 4: manual_assist", "Single-endpoint controlled HTTP test + masked repro", "Used for PoC confirmation via 'tirweb manual-test'"],
        ["RBAC: viewer / analyst / admin", "Tiered least-privilege Bearer API roles", "Provisioned via 'tirweb user' (SHA-256 token digests)"],
    ]
    for r in overview_rows:
        ws_overview.append(r)
    _style_sheet(ws_overview, {1: 28, 2: 48, 3: 54})

    ws_pre = wb.create_sheet("Pre-Assessment Checklist")
    ws_pre.append(["Step ID", "Phase", "Analyst Task", "Verified Command / Action", "Status", "Analyst Initials", "Notes"])
    pre_rows = [
        ["PRE-01", "Preflight", "Verify version, runtime, and installed optional tools", "tirweb --version && tirweb doctor", "Pending", "", "Confirm HTTPx Suite = READY"],
        ["PRE-02", "Preflight", "Validate target YAML rulepack before running", "tirweb validate --checklist rules/tirweb_api_v1.yaml", "Pending", "", "Use tirweb_wstg_v42_full.yaml for Web"],
        ["PRE-03", "Config", "Generate starter config templates if new client", "tirweb init-config --out-dir ./configs", "Pending", "", "Populate auth/identities tokens"],
        ["PRE-04", "Scope", "Confirm written authorization & engagement ticket", "--engagement-id <ID> --env <staging|production>", "Pending", "", "Production requires --confirm-authorized"],
        ["PRE-05", "Database", "Take verified pre-campaign SQLite backup", "tirweb db --db tirweb.db --backup bak.db --stats", "Pending", "", "Enforces integrity_check=ok"],
    ]
    for r in pre_rows:
        ws_pre.append(r)
    _style_sheet(ws_pre, {1: 10, 2: 14, 3: 38, 4: 46, 5: 14, 6: 16, 7: 34})

    ws_exec = wb.create_sheet("Execution Playbook")
    ws_exec.append(["Step ID", "Capability", "Exact CLI Command", "Expected Artifact", "Completed", "Remarks"])
    exec_rows = [
        ["EX-01", "API Attack Surface Discovery", "tirweb discover -t <URL> --spec <openapi> --graphql-schema <gql> --proto <proto> --har <har> -o inventory.json", "inventory.json", "Pending", "Inspect shadow/unauth endpoints"],
        ["EX-02", "Full Web Audit (WSTG v4.2)", "tirweb scan -t <URL> -c rules/tirweb_wstg_v42_full.yaml --client <NAME> --db tirweb.db -o web.html --json-out web.json", "web.html, web.json", "Pending", "Includes CERT-In / DPDP / RBI mappings"],
        ["EX-03", "API + Multi-Role BOLA/BFLA", "tirweb scan -t <URL> -c rules/tirweb_api_v1.yaml --client <NAME> --spec <openapi> --identities identities.yaml --db tirweb.db -o api.html --sarif-out api.sarif", "api.html, api.sarif", "Pending", "Cross-checks Alice/Bob/Admin"],
        ["EX-04", "Manual Validation (Mode 4)", "tirweb manual-test -t <URL> -e /orders/ORD-101 -X GET --auth-file auth.yaml", "Terminal cURL & masked evidence", "Pending", "Verify HYBRID_REVIEW findings"],
        ["EX-05", "Finding Triage & ASM Ownership", "tirweb triage --db tirweb.db --uid <UID> --status CONFIRMED && tirweb asm --db tirweb.db --app <APP> ...", "Updated SQLite DB", "Pending", "Record owner & justification"],
        ["EX-06", "Executive PDF & Dashboard", "tirweb report -i api.json --client <NAME> -o final.pdf && tirweb dashboard --db tirweb.db -o dashboard.html", "final.pdf, dashboard.html", "Pending", "Share standalone HTML/PDF offline"],
        ["EX-07", "Regression Retest After Fix", "tirweb regression -t <URL> -c rules/tirweb_api_v1.yaml --db tirweb.db --auth-file auth.yaml -o retest.json", "retest.json", "Pending", "Confirms FIXED vs STILL_VULNERABLE"],
    ]
    for r in exec_rows:
        ws_exec.append(r)
    _style_sheet(ws_exec, {1: 10, 2: 28, 3: 58, 4: 24, 5: 12, 6: 34})

    ws_ctrl = wb.create_sheet("Key Controls Sign-Off")
    ws_ctrl.append(["Control Family", "Check IDs", "Verification Scope", "Manual Review Needed?", "Sign-Off Status"])
    ctrl_rows = [
        ["Broken Object Level Auth (BOLA/IDOR)", "API-IAM-001, WEB-ATHZ-004", "Cross-user horizontal access using dual/multi identities", "Confirm multi-tenant ID ownership", "Pending"],
        ["Broken Function Level Auth (BFLA)", "API-IAM-002", "Anonymous / standard user access to admin endpoints", "Verify RBAC role matrix", "Pending"],
        ["Authentication, JWT & OIDC", "API-IAM-003, API-IAM-004, WEB-AUTH-*", "alg:none, malformed Bearer acceptance, session cookies", "Review OAuth consent/PKCE flows", "Pending"],
        ["Security Headers, TLS & CORS", "API-INF-004, WEB-CONF-*, WEB-CRYP-*", "HSTS, CSP, XFO, XCTO, CORS reflection, cleartext checks", "Validate intentional public origins", "Pending"],
        ["GraphQL, gRPC & WebSocket", "API-INF-003, API-PRO-001, API-PRO-002", "Introspection, depth limits, CSWSH Origin, HTTP/2 metadata", "Verify domain operation rules", "Pending"],
        ["Stateful Business Logic Workflows", "API-LOG-001", "Skip-step / replay across 7 sector YAML playbooks", "Customize steps for app flows", "Pending"],
        ["SSRFs & Injection Canaries", "API-INJ-001, API-INJ-002, WEB-INPV-*", "Bounded fuzzing + controlled --ssrf-callback-url canary", "Review callback server telemetry", "Pending"],
    ]
    for r in ctrl_rows:
        ws_ctrl.append(r)
    _style_sheet(ws_ctrl, {1: 32, 2: 28, 3: 48, 4: 30, 5: 16})

    out_path.parent.mkdir(parents=True, exist_ok=True)
    wb.save(out_path)


def main() -> int:
    """Build all offline HTML docs, WeasyPrint PDFs, and Excel checklist."""
    render_doc(
        DOCS / "01_User_Manual" / "source" / "TIRweb_User_Manual.md",
        DOCS / "01_User_Manual" / "TIRweb_User_Manual.html",
        "TIRweb End-User Operational Manual",
        DOCS / "01_User_Manual" / "TIRweb_User_Manual.pdf",
    )
    render_doc(
        DOCS / "02_Installation_Guide" / "Installation_Guide.md",
        DOCS / "02_Installation_Guide" / "Installation_Guide.html",
        "TIRweb Installation & Deployment Guide",
    )
    render_doc(
        DOCS / "03_Quick_Start" / "Quick_Start_Guide.md",
        DOCS / "03_Quick_Start" / "Quick_Start_Guide.html",
        "TIRweb 5-Minute Quick Start Guide",
        DOCS / "03_Quick_Start" / "Quick_Start_Guide.pdf",
    )
    render_doc(
        DOCS / "05_Command_Reference" / "Command_Reference.md",
        DOCS / "05_Command_Reference" / "Command_Reference.html",
        "TIRweb Complete CLI & REST API Command Reference",
    )
    render_doc(
        DOCS / "06_Troubleshooting" / "Troubleshooting_Guide.md",
        DOCS / "06_Troubleshooting" / "Troubleshooting_Guide.html",
        "TIRweb Troubleshooting & Diagnostics Guide",
        DOCS / "06_Troubleshooting" / "Troubleshooting_Guide.pdf",
    )
    build_analyst_checklist_xlsx(
        DOCS / "07_Sample_Assessments" / "TIRweb_Analyst_Execution_Checklist.xlsx"
    )
    print("Documentation HTML, PDF, and XLSX deliverables built successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
