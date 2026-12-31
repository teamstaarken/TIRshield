from __future__ import annotations

"""
TIRad v1.0.0 Optional PDF Exporter (WeasyPrint adapter, zero mandatory dependency).

Uses WeasyPrint if installed with its native GTK3/Cairo runtime. Otherwise
returns a clean graceful fallback message pointing operators to the offline HTML report.
"""

from pathlib import Path
from typing import Optional, Tuple


def export_pdf_optional(html_path: Path, pdf_path: Path) -> Tuple[bool, Optional[str], str]:
    """
    Attempt to render `html_path` to `pdf_path` using optional WeasyPrint.
    Returns (success, output_path_or_none, message).
    """
    try:
        from weasyprint import HTML  # type: ignore[import-not-found]
    except Exception as exc:
        return (
            False,
            None,
            (
                f"Optional PDF export skipped ({type(exc).__name__}: WeasyPrint/GTK3 not available). "
                f"Use the offline HTML report directly at '{html_path}', or install optional PDF support "
                "(pip install weasyprint + GTK3 runtime on Windows)."
            ),
        )

    try:
        out_p = Path(pdf_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        HTML(filename=str(html_path)).write_pdf(str(out_p))
        return True, str(out_p), f"Exported PDF report to '{out_p}'."
    except Exception as exc:
        return (
            False,
            None,
            (
                f"Optional PDF export failed gracefully ({type(exc).__name__}: {exc}). "
                f"HTML report remains available at '{html_path}'."
            ),
        )
