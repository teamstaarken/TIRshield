"""In-house Stage 1 declarative HTTP email registration/existence collector.

Replaces external GPL email-check tools cleanly using `httpx` and an internal
JSON/YAML registry (`siig/data/email_probes.json`), strictly enforcing non-intrusive
zero-notification probes (`notifies_target: false`).
"""

from __future__ import annotations

import asyncio
import hashlib
import time
import urllib.parse
from pathlib import Path
from typing import Any

import httpx

from siig.collectors.declarative import (
    DATA_DIR,
    execute_declarative_probe,
    load_declarative_registry,
)
from siig.core.base import BaseAdapter, safe_http_get
from siig.schemas import AdapterResult, Finding, TargetInput

DEFAULT_EMAIL_PROBES_PATH: Path = DATA_DIR / "email_probes.json"


class EmailProbeCollector(BaseAdapter):
    """Native async HTTP probe checking non-notifying email endpoints."""

    name = "email_probe"
    description = "In-house declarative email registration/profile probes (zero notifications)"
    default_timeout = 22.0
    requires_network = True
    supported_entities = ("email",)

    def __init__(
        self,
        *,
        probes_path: Path | None = None,
        hibp_api_key: str | None = None,
        http_timeout: float = 8.0,
        max_concurrency: int = 6,
        opsec_hash_only: bool = False,
    ) -> None:
        self.probes_path = probes_path or DEFAULT_EMAIL_PROBES_PATH
        self.hibp_api_key = hibp_api_key
        self.http_timeout = http_timeout
        self.max_concurrency = max(1, max_concurrency)
        self.opsec_hash_only = opsec_hash_only

    def is_applicable(self, target: TargetInput) -> bool:
        return target.email is not None

    def load_probes(self) -> list[dict[str, Any]]:
        registry = load_declarative_registry(self.probes_path)
        return [
            p
            for p in (registry.get("probes") or [])
            if isinstance(p, dict) and p.get("enabled", True)
        ]

    async def _run_single_probe(
        self,
        client: httpx.AsyncClient,
        semaphore: asyncio.Semaphore,
        spec: dict[str, Any],
        variables: dict[str, str],
        req_timeout: float,
    ) -> Finding:
        async with semaphore:
            exists, profile_url, extracted, err = await execute_declarative_probe(
                client, spec, variables, timeout=req_timeout
            )

        meta: dict[str, Any] = {
            "domain": spec.get("domain"),
            "category": spec.get("category"),
            "outbound_exposure": spec.get("outbound_exposure", "plaintext_email"),
            "notifies_target": False,
            **extracted,
        }
        if spec.get("name") == "Gravatar":
            meta["lookup_method"] = "sha256_hash"
            # Normalize verified_accounts if present
            if isinstance(meta.get("verified_accounts"), list):
                meta["verified_accounts"] = [
                    {
                        "service": a.get("shortname"),
                        "url": a.get("url"),
                        "username": a.get("username"),
                    }
                    for a in meta["verified_accounts"]
                    if isinstance(a, dict)
                ]
        if spec.get("name") == "GitHub (public email)" and isinstance(meta.get("matches"), list):
            meta["matches"] = [
                {
                    "login": item.get("login"),
                    "html_url": item.get("html_url"),
                    "avatar_url": item.get("avatar_url"),
                }
                for item in meta["matches"]
                if isinstance(item, dict)
            ]

        conf = float(spec.get("confidence", 0.85)) if exists is True else (0.75 if exists is False else 0.0)
        return self.make_finding(
            entity_type="email",
            platform=str(spec.get("name") or spec.get("domain") or "email_probe"),
            exists=exists,
            url=profile_url,
            confidence=conf,
            signals=[f"email:{variables['email']}"] if exists is True else [],
            metadata={k: v for k, v in meta.items() if v not in (None, "", [])},
            error=err,
        )

    async def _check_hibp(
        self, client: httpx.AsyncClient, normalized_email: str, timeout: float
    ) -> Finding | None:
        if not self.hibp_api_key:
            return None
        encoded = urllib.parse.quote(normalized_email, safe="")
        url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{encoded}?truncateResponse=true"
        headers = {"hibp-api-key": self.hibp_api_key, "Accept": "application/json"}
        base_meta = {"outbound_exposure": "plaintext_email"}
        response, err = await safe_http_get(client, url, headers=headers, timeout=timeout)
        if err or response is None:
            return self.make_finding(
                entity_type="email",
                platform="Have I Been Pwned",
                exists=None,
                url="https://haveibeenpwned.com/",
                metadata=base_meta,
                error=err or "no_response",
            )
        if response.status_code == 404:
            return self.make_finding(
                entity_type="email",
                platform="Have I Been Pwned",
                exists=False,
                url="https://haveibeenpwned.com/",
                confidence=0.95,
                metadata=base_meta,
            )
        if response.status_code == 429:
            return self.make_finding(
                entity_type="email",
                platform="Have I Been Pwned",
                exists=None,
                url="https://haveibeenpwned.com/",
                metadata=base_meta,
                error="rate_limited",
            )
        if response.status_code == 200:
            try:
                breaches = [b.get("Name") for b in response.json() if isinstance(b, dict) and b.get("Name")]
            except ValueError:
                breaches = []
            return self.make_finding(
                entity_type="email",
                platform="Have I Been Pwned",
                exists=True,
                url="https://haveibeenpwned.com/",
                confidence=0.98,
                signals=[f"email:{normalized_email}"],
                metadata={**base_meta, "breach_count": len(breaches), "breaches": breaches},
            )
        return self.make_finding(
            entity_type="email",
            platform="Have I Been Pwned",
            exists=None,
            url="https://haveibeenpwned.com/",
            metadata=base_meta,
            error=f"http_{response.status_code}",
        )

    async def collect(
        self,
        target: TargetInput,
        *,
        client: httpx.AsyncClient | None = None,
        timeout: float | None = None,
    ) -> AdapterResult:
        started = time.monotonic()
        if target.email is None:
            return self.build_result(
                [], started_monotonic=started, forced_status="skipped", message="No email target."
            )

        norm = target.email.normalized
        variables = {
            "email": norm,
            "email_encoded": urllib.parse.quote(norm, safe=""),
            "email_sha256": hashlib.sha256(norm.encode("utf-8")).hexdigest(),
            "email_md5": hashlib.md5(norm.encode("utf-8")).hexdigest(),
            "local_part": target.email.local_part,
            "domain": target.email.domain,
        }

        all_probes = self.load_probes()
        selected = [p for p in all_probes if p.get("opsec_safe")] if self.opsec_hash_only else all_probes

        req_timeout = min(timeout or self.default_timeout, self.http_timeout)
        semaphore = asyncio.Semaphore(self.max_concurrency)
        owns_client = client is None
        http_client = client or httpx.AsyncClient(verify=True)
        try:
            tasks = [
                self._run_single_probe(http_client, semaphore, spec, variables, req_timeout)
                for spec in selected
            ]
            if self.hibp_api_key and not self.opsec_hash_only:
                tasks.append(self._check_hibp(http_client, norm, req_timeout))
            raw = await asyncio.gather(*tasks, return_exceptions=True)
        finally:
            if owns_client:
                await http_client.aclose()

        findings = [item for item in raw if isinstance(item, Finding)]
        msg = (
            "OPSEC hash-only: checked SHA-256 hash probes only."
            if self.opsec_hash_only
            else f"Executed {len(selected)} declarative zero-notification email probe(s)."
        )
        return self.build_result(findings, started_monotonic=started, message=msg)
