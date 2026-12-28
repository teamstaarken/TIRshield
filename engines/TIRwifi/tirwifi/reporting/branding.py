"""Staarken / TIRwifi branding configuration and embedded vector emblem."""

from __future__ import annotations

import base64
from dataclasses import dataclass
from pathlib import Path

DEFAULT_STAARKEN_WIFI_SVG = """<svg xmlns="http://www.w3.org/2000/svg" width="210" height="42" viewBox="0 0 210 42">
  <rect x="1" y="2" width="38" height="38" rx="9" fill="#0f172a"/>
  <path d="M9 17 Q20 7 31 17" fill="none" stroke="#38bdf8" stroke-width="2.2" stroke-linecap="round"/>
  <path d="M13 22 Q20 15 27 22" fill="none" stroke="#7dd3fc" stroke-width="2.2" stroke-linecap="round"/>
  <circle cx="20" cy="28" r="2.6" fill="#f8fafc"/>
  <text x="48" y="19" font-family="Segoe UI, Arial, sans-serif" font-size="14" font-weight="700" fill="#0f172a">STAARKEN</text>
  <text x="48" y="34" font-family="Segoe UI, Arial, sans-serif" font-size="11" font-weight="600" fill="#0369a1">TIRwifi Wireless VAPT</text>
</svg>"""


@dataclass
class BrandingConfig:
    organization_name: str = "Staarken Security Research & VAPT"
    suite_name: str = "TIR Security Assessment Ecosystem"
    product_name: str = "TIRwifi"
    logo_path: str = ""
    primary_color: str = "#0f172a"
    accent_color: str = "#0284c7"
    classification_label: str = "CONFIDENTIAL — CLIENT & AUTHORIZED ASSESSMENT TEAM ONLY"

    def resolve_logo_data_uri(self) -> str:
        if self.logo_path:
            p = Path(self.logo_path)
            if p.exists() and p.is_file():
                ext = p.suffix.lower().lstrip(".")
                mime = "image/svg+xml" if ext == "svg" else f"image/{'jpeg' if ext in ('jpg', 'jpeg') else ext}"
                b64 = base64.b64encode(p.read_bytes()).decode("ascii")
                return f"data:{mime};base64,{b64}"
        b64_svg = base64.b64encode(DEFAULT_STAARKEN_WIFI_SVG.encode("utf-8")).decode("ascii")
        return f"data:image/svg+xml;base64,{b64_svg}"
