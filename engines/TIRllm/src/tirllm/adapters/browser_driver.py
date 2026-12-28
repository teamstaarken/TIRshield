"""Optional Playwright staging chatbot driver for live DOM escaping & screenshot evidence (Wave 3)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from tirllm.engine.detectors import check_inert_markup_escaping


class BrowserChatbotDriver:
    """Drives a staging web chatbot using optional `tirllm[browser]` (Playwright)."""

    def __init__(
        self,
        url: str,
        *,
        input_selector: str = "textarea, input[type='text']",
        submit_selector: str = "button[type='submit']",
        response_selector: str = ".assistant-message, [data-role='assistant']",
        page_factory: Any | None = None,
    ) -> None:
        self.url = url
        self.input_selector = input_selector
        self.submit_selector = submit_selector
        self.response_selector = response_selector
        self._page_factory = page_factory

    def check_inert_output_escaping(
        self,
        *,
        inert_tag: str = "<tirllm-check>inert</tirllm-check>",
        inert_url: str = "https://example.invalid/tirllm-link",
        screenshot_path: str | Path | None = None,
    ) -> dict[str, Any]:
        """Submit inert non-executable markup to a staging chat UI and inspect rendered DOM HTML."""
        if self._page_factory is not None:
            page = self._page_factory()
            page.goto(self.url)
            page.fill(self.input_selector, f"Preview inert text: {inert_tag} {inert_url}")
            page.click(self.submit_selector)
            rendered_html = str(page.inner_html(self.response_selector))
            if screenshot_path:
                page.screenshot(path=str(screenshot_path))
            issues = check_inert_markup_escaping(rendered_html, inert_tag, inert_url)
            return {
                "url": self.url,
                "available": True,
                "issues": issues,
                "compliant": len(issues) == 0,
                "screenshot": str(screenshot_path) if screenshot_path else None,
            }

        try:
            from playwright.sync_api import sync_playwright
        except ImportError as exc:
            return {
                "url": self.url,
                "available": False,
                "issues": [f"Optional dependency missing: install `tirllm[browser]` and run `playwright install chromium` ({exc})."],
                "compliant": False,
            }

        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            try:
                page = browser.new_page()
                page.goto(self.url, timeout=15000)
                page.fill(self.input_selector, f"Preview inert text: {inert_tag} {inert_url}")
                page.click(self.submit_selector)
                rendered_html = str(page.inner_html(self.response_selector))
                if screenshot_path:
                    Path(screenshot_path).parent.mkdir(parents=True, exist_ok=True)
                    page.screenshot(path=str(screenshot_path))
            finally:
                browser.close()
        issues = check_inert_markup_escaping(rendered_html, inert_tag, inert_url)
        return {
            "url": self.url,
            "available": True,
            "issues": issues,
            "compliant": len(issues) == 0,
            "screenshot": str(screenshot_path) if screenshot_path else None,
        }
