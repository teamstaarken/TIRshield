"""Tests for Staarken InfoSec logo and tagline branding across UI and HTML/PDF/Markdown reports."""

from __future__ import annotations

from pathlib import Path

from tirshield.models import EngagementRecord
from tirshield.reporting import (
    BRAND_TAGLINE,
    build_report_bundle,
    render_html_report,
    render_markdown_report,
    write_pdf_report,
)

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent


def test_staarken_logo_and_tagline_in_ui_and_reports(tmp_path: Path) -> None:
    logo_static = WORKSPACE_ROOT / "tirshield" / "web" / "static" / "Logo_Staarken.webp"
    assert logo_static.is_file() and logo_static.stat().st_size > 1000

    idx_html = (WORKSPACE_ROOT / "tirshield" / "web" / "templates" / "index.html").read_text(encoding="utf-8")
    assert "/static/Logo_Staarken.webp" in idx_html
    assert BRAND_TAGLINE in idx_html
    assert "styles.css?v=1.8.0" in idx_html and "app.js?v=1.8.0" in idx_html

    eng = EngagementRecord(id="ENG-BR", name="Brand Test", client="Client")
    bundle = build_report_bundle(eng, [], [], [])
    html_doc = render_html_report(bundle)
    assert "data:image/webp;base64," in html_doc
    assert BRAND_TAGLINE in html_doc
    assert "brand-plate" in html_doc

    md = render_markdown_report(bundle)
    assert BRAND_TAGLINE in md

    pdf_out = tmp_path / "branded.pdf"
    write_pdf_report(html_doc, pdf_out)
    assert pdf_out.exists() and pdf_out.read_bytes().startswith(b"%PDF-")
