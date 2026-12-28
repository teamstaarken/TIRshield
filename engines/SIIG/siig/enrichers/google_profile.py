"""Stage 2 (Optional): Google / Google Workspace Public Profile Connector.

For Gmail / Google Workspace inputs, supports an optional configurable research-session
or authorized Google People/Workspace API connector (`SIIG_GOOGLE_PROFILE_ENDPOINT`,
`SIIG_GOOGLE_PROFILE_TOKEN`, `SIIG_GOOGLE_RESEARCH_COOKIE`) to resolve publicly exposed
display names and linked public contributor profiles where permitted.
"""

from __future__ import annotations

import time
import urllib.parse

import httpx

from siig.core.base import BaseAdapter, safe_http_get
from siig.schemas import AdapterResult, TargetInput


class GoogleProfileEnricher(BaseAdapter):
    """Optional Stage 2 connector for Google / Workspace public profile display names."""

    name = "google_profile"
    description = "Stage 2 optional Google / Workspace public display-name & contributor profile check"
    default_timeout = 12.0
    requires_network = True
    supported_entities = ("email",)

    def __init__(
        self,
        *,
        endpoint: str | None = None,
        bearer_token: str | None = None,
        research_cookie: str | None = None,
        http_timeout: float = 8.0,
    ) -> None:
        self.endpoint = endpoint
        self.bearer_token = bearer_token
        self.research_cookie = research_cookie
        self.http_timeout = http_timeout

    def is_applicable(self, target: TargetInput) -> bool:
        if target.email is None:
            return False
        if target.email.domain in {"gmail.com", "googlemail.com"}:
            return True
        return any("google" in mx.lower() for mx in target.email.mx_records)

    def is_configured(self) -> bool:
        return bool(self.endpoint and (self.bearer_token or self.research_cookie))

    async def collect(
        self,
        target: TargetInput,
        *,
        client: httpx.AsyncClient | None = None,
        timeout: float | None = None,
    ) -> AdapterResult:
        started = time.monotonic()
        if not self.is_applicable(target) or target.email is None:
            return self.build_result(
                [],
                started_monotonic=started,
                forced_status="skipped",
                message="Not a Gmail / Google Workspace target.",
            )

        if not self.is_configured():
            return self.build_result(
                [],
                started_monotonic=started,
                forced_status="skipped",
                message="Optional connector not configured (set SIIG_GOOGLE_PROFILE_ENDPOINT + TOKEN/COOKIE).",
            )

        assert self.endpoint
        url = self.endpoint.format(
            email=urllib.parse.quote(target.email.normalized, safe=""),
            email_raw=target.email.normalized,
        )
        headers: dict[str, str] = {"Accept": "application/json"}
        if self.bearer_token:
            headers["Authorization"] = f"Bearer {self.bearer_token}"
        if self.research_cookie:
            headers["Cookie"] = self.research_cookie

        req_timeout = min(timeout or self.default_timeout, self.http_timeout)
        owns_client = client is None
        http_client = client or httpx.AsyncClient(verify=True)
        try:
            resp, err = await safe_http_get(http_client, url, headers=headers, timeout=req_timeout)
        finally:
            if owns_client:
                await http_client.aclose()

        if err or resp is None:
            f = self.make_finding(
                entity_type="email",
                platform="Google / Workspace Profile",
                exists=None,
                signals=[f"email:{target.email.normalized}"],
                error=err or "no_response",
            )
            return self.build_result([f], started_monotonic=started)

        if resp.status_code == 404:
            f = self.make_finding(
                entity_type="email",
                platform="Google / Workspace Profile",
                exists=False,
                confidence=0.85,
                signals=[f"email:{target.email.normalized}"],
            )
            return self.build_result([f], started_monotonic=started)

        if resp.status_code != 200:
            f = self.make_finding(
                entity_type="email",
                platform="Google / Workspace Profile",
                exists=None,
                signals=[f"email:{target.email.normalized}"],
                error="rate_limited" if resp.status_code == 429 else f"http_{resp.status_code}",
            )
            return self.build_result([f], started_monotonic=started)

        try:
            data = resp.json()
        except ValueError:
            f = self.make_finding(
                entity_type="email",
                platform="Google / Workspace Profile",
                exists=None,
                error="invalid_json",
            )
            return self.build_result([f], started_monotonic=started)

        display_name = (
            data.get("displayName")
            or data.get("display_name")
            or data.get("name")
            or ((data.get("names") or [{}])[0].get("displayName") if isinstance(data.get("names"), list) else None)
        )
        profile_url = data.get("profileUrl") or data.get("profile_url") or data.get("contributorUrl")
        avatar_url = data.get("photoUrl") or data.get("avatar_url")
        names = [str(display_name).strip()] if isinstance(display_name, str) and display_name.strip() else []

        f = self.make_finding(
            entity_type="email",
            platform="Google / Workspace Profile",
            exists=bool(names or profile_url),
            url=profile_url,
            confidence=0.9 if names else 0.6,
            signals=[f"email:{target.email.normalized}"],
            metadata={
                "kind": "stage2_google_profile",
                "display_name": display_name,
                "candidate_names": names,
                "avatar_url": avatar_url,
            },
        )
        return self.build_result([f], started_monotonic=started, message="Queried Google / Workspace profile connector.")
