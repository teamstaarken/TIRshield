"""Staarken / TIR branding configuration and configurable report logo rendering."""

from __future__ import annotations

import base64
from dataclasses import dataclass
from pathlib import Path

DEFAULT_STAARKEN_TIR_SVG = """<svg xmlns="http://www.w3.org/2000/svg" width="190" height="40" viewBox="0 0 190 40">
  <rect x="1" y="2" width="36" height="36" rx="8" fill="#1e3a8a"/>
  <path d="M19 8 L29 13 V21 C29 27 24.5 31.5 19 33 C13.5 31.5 9 27 9 21 V13 Z" fill="none" stroke="#38bdf8" stroke-width="2.2"/>
  <ellipse cx="19" cy="17.5" rx="5.5" ry="2.2" fill="none" stroke="#f8fafc" stroke-width="1.6"/>
  <path d="M13.5 17.5 V23.5 C13.5 24.7 16 25.7 19 25.7 C22 25.7 24.5 24.7 24.5 23.5 V17.5" fill="none" stroke="#f8fafc" stroke-width="1.6"/>
  <text x="46" y="19" font-family="Segoe UI, Arial, sans-serif" font-size="14" font-weight="700" fill="#0f172a">STAARKEN</text>
  <text x="46" y="33" font-family="Segoe UI, Arial, sans-serif" font-size="11" font-weight="600" fill="#1e3a8a">TIRdb Security Suite</text>
</svg>"""


@dataclass
class BrandingConfig:
    organization_name: str = "Staarken Security Research & VAPT"
    suite_name: str = "TIR Security Assessment Ecosystem"
    product_name: str = "TIRdb"
    logo_path: str = ""
    primary_color: str = "#1e3a8a"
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
        b64_svg = base64.b64encode(DEFAULT_STAARKEN_TIR_SVG.encode("utf-8")).decode("ascii")
        return f"data:image/svg+xml;base64,{b64_svg}"
