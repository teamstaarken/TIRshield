"""In-house Stage 1 username & email-prefix enumeration engine.

Driven by SIIG's internal platform-signature registry (`siig/data/platform_signatures.json`)
supporting HTTP status codes, JSON paths, body regex checks, and negative error strings.
"""

from __future__ import annotations

import asyncio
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
from siig.core.base import BaseAdapter
from siig.schemas import AdapterResult, Finding, TargetInput

DEFAULT_SIGNATURES_PATH: Path = DATA_DIR / "platform_signatures.json"


class HandleEnumCollector(BaseAdapter):
    """Native async handle enumerator backed by SIIG's platform-signature registry."""

    name = "handle_enum"
    description = "In-house username & email-prefix enumeration across internal platform signatures"
    default_timeout = 24.0
    requires_network = True
    supported_entities = ("username",)

    def __init__(
        self,
        *,
        signatures_path: Path | None = None,
        platforms: list[dict[str, Any]] | None = None,
        max_concurrency: int = 8,
        max_candidates: int = 3,
        http_timeout: float = 6.0,
        reddit_http_timeout: float = 4.0,
        reddit_bearer_token: str | None = None,
        opsec_hash_only: bool = False,
    ) -> None:
        self.signatures_path = signatures_path or DEFAULT_SIGNATURES_PATH
        self._explicit_platforms = platforms
        self.max_concurrency = max(1, max_concurrency)
        self.max_candidates = max(1, max_candidates)
        self.http_timeout = http_timeout
        self.reddit_http_timeout = reddit_http_timeout
        self.reddit_bearer_token = reddit_bearer_token
        self.opsec_hash_only = opsec_hash_only

    def load_platforms(self) -> list[dict[str, Any]]:
        if self._explicit_platforms is not None:
            return self._explicit_platforms
        registry = load_declarative_registry(self.signatures_path)
        return [
            p
            for p in (registry.get("platforms") or [])
            if isinstance(p, dict) and p.get("enabled", True)
        ]

    def _selected_handles(self, target: TargetInput) -> list[str]:
        if self.opsec_hash_only:
            # Never leak email-derived local parts in hash-only mode; only explicit non-email handles
            out: list[str] = []
            for h in target.manual_usernames:
                c = h.strip().lstrip("@").lower()
                if c and c not in out:
                    out.append(c)
            if target.company:
                for h in target.company.candidate_handles:
                    c = h.strip().lower()
                    if c and c not in out:
                        out.append(c)
            return out[: self.max_candidates]
        return target.all_candidate_usernames[: self.max_candidates]

    def is_applicable(self, target: TargetInput) -> bool:
        return bool(self._selected_handles(target))

    async def _probe_one(
        self,
        client: httpx.AsyncClient,
        semaphore: asyncio.Semaphore,
        spec: dict[str, Any],
        handle: str,
        *,
        is_primary: bool,
        is_manual: bool,
        is_role_prefix: bool,
        default_req_timeout: float,
    ) -> Finding:
        encoded = urllib.parse.quote(handle, safe="")
        variables = {"handle": encoded, "handle_raw": handle}
        url_override: str | None = None
        extra_headers: dict[str, str] | None = None
        req_timeout = float(spec.get("timeout_override") or default_req_timeout)

        if spec.get("name") == "Reddit":
            req_timeout = min(req_timeout, self.reddit_http_timeout)
            if self.reddit_bearer_token:
                url_override = f"https://oauth.reddit.com/user/{encoded}/about"
                extra_headers = {"Authorization": f"Bearer {self.reddit_bearer_token}"}

        async with semaphore:
            exists, profile_url, extracted, err = await execute_declarative_probe(
                client,
                spec,
                variables,
                timeout=req_timeout,
                url_override=url_override,
                extra_headers=extra_headers,
            )

        if err and err.startswith("timeout"):
            err = f"tarpit_or_{err}"

        base_meta: dict[str, Any] = {
            "handle": handle,
            "category": spec.get("category", "social"),
            "is_primary_handle": is_primary,
            "is_manual_handle": is_manual,
            "outbound_exposure": "public_handle",
        }
        if is_role_prefix and not is_manual:
            base_meta["pivot_note"] = "Generic role prefix (e.g. info/admin) — verify ownership manually."

        if exists is not True:
            return self.make_finding(
                entity_type="username",
                platform=str(spec["name"]),
                exists=exists,
                url=profile_url,
                confidence=0.78 if exists is False else 0.0,
                metadata=base_meta,
                error=err,
            )

        confidence = float(spec.get("confidence", 0.72))
        if is_manual:
            confidence = min(0.9, round(confidence + 0.08, 2))
        elif not is_primary:
            confidence = round(confidence * 0.85, 2)
        if is_role_prefix and not is_manual:
            confidence = min(confidence, 0.35)

        return self.make_finding(
            entity_type="username",
            platform=str(spec["name"]),
            exists=True,
            url=profile_url,
            confidence=confidence,
            signals=[f"username:{handle}"],
            metadata={**base_meta, **extracted},
        )

    async def collect(
        self,
        target: TargetInput,
        *,
        client: httpx.AsyncClient | None = None,
        timeout: float | None = None,
    ) -> AdapterResult:
        started = time.monotonic()
        handles = self._selected_handles(target)
        if not handles:
            return self.build_result(
                [],
                started_monotonic=started,
                forced_status="skipped",
                message="Skipped email-derived handle enum in OPSEC hash-only mode."
                if self.opsec_hash_only
                else "No manual, email-derived, or company handles available.",
            )

        platforms = self.load_platforms()
        manual_set = {h.strip().lstrip("@").lower() for h in target.manual_usernames}
        is_role_prefix = target.email.is_role_prefix if target.email else False
        default_req_timeout = min(timeout or self.default_timeout, self.http_timeout)
        semaphore = asyncio.Semaphore(self.max_concurrency)
        owns_client = client is None
        http_client = client or httpx.AsyncClient(verify=True)

        try:
            tasks = [
                self._probe_one(
                    http_client,
                    semaphore,
                    spec,
                    handle,
                    is_primary=(idx == 0),
                    is_manual=(handle in manual_set),
                    is_role_prefix=is_role_prefix,
                    default_req_timeout=default_req_timeout,
                )
                for idx, handle in enumerate(handles)
                for spec in platforms
            ]
            raw = await asyncio.gather(*tasks, return_exceptions=True)
        finally:
            if owns_client:
                await http_client.aclose()

        findings = [item for item in raw if isinstance(item, Finding)]
        return self.build_result(
            findings,
            started_monotonic=started,
            message=f"Checked {len(platforms)} platform signatures across {len(handles)} handle(s).",
        )
