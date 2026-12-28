"""In-house Stage 1 phone registration & ENUM probe collector.

Replaces external GPL phone-enumeration tools cleanly using declarative YAML/JSON
probe rules (`siig/data/phone_probes.json`) that enforce `triggers_otp: false`, plus
standardized boolean existence results and optional authorized Caller-ID APIs.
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

DEFAULT_PHONE_PROBES_PATH: Path = DATA_DIR / "phone_probes.json"


class PhoneProbeCollector(BaseAdapter):
    """Native async HTTP probes verifying phone registration without triggering OTPs."""

    name = "phone_probe"
    description = "In-house declarative phone registration probes (zero-OTP / non-intrusive)"
    default_timeout = 18.0
    requires_network = True
    supported_entities = ("phone",)

    def __init__(
        self,
        *,
        probes_path: Path | None = None,
        http_timeout: float = 8.0,
        max_concurrency: int = 4,
        opsec_hash_only: bool = False,
    ) -> None:
        self.probes_path = probes_path or DEFAULT_PHONE_PROBES_PATH
        self.http_timeout = http_timeout
        self.max_concurrency = max(1, max_concurrency)
        self.opsec_hash_only = opsec_hash_only

    def is_applicable(self, target: TargetInput) -> bool:
        return target.phone is not None

    def load_probes(self) -> list[dict[str, Any]]:
        registry = load_declarative_registry(self.probes_path)
        return [
            p
            for p in (registry.get("probes") or [])
            if isinstance(p, dict) and p.get("enabled", True)
        ]

    async def _run_probe(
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
        conf = float(spec.get("confidence", 0.8)) if exists is True else (0.7 if exists is False else 0.0)
        return self.make_finding(
            entity_type="phone",
            platform=str(spec.get("name") or spec.get("domain") or "phone_probe"),
            exists=exists,
            url=profile_url,
            confidence=conf,
            signals=[f"phone:{variables['e164']}"] if exists is True else [],
            metadata={
                "kind": "phone_registration_probe",
                "domain": spec.get("domain"),
                "category": spec.get("category"),
                "triggers_otp": False,
                **extracted,
            },
            error=err,
        )

    async def collect(
        self,
        target: TargetInput,
        *,
        client: httpx.AsyncClient | None = None,
        timeout: float | None = None,
    ) -> AdapterResult:
        started = time.monotonic()
        if target.phone is None:
            return self.build_result(
                [], started_monotonic=started, forced_status="skipped", message="No phone target."
            )
        if self.opsec_hash_only:
            return self.build_result(
                [],
                started_monotonic=started,
                forced_status="skipped",
                message="OPSEC hash-only mode: outbound phone probes skipped.",
            )

        probes = self.load_probes()
        if not probes:
            return self.build_result(
                [],
                started_monotonic=started,
                forced_status="completed",
                message="No passive zero-OTP HTTP phone probes enabled (custom rules via SIIG_PHONE_PROBES_PATH).",
            )

        phone = target.phone
        digits_full = f"{phone.country_code}{phone.national_number}"
        variables = {
            "e164": phone.e164,
            "e164_encoded": urllib.parse.quote(phone.e164, safe=""),
            "country_code": phone.country_code,
            "national_number": phone.national_number,
            "digits_full": digits_full,
            "region": phone.region_code or "IN",
        }

        req_timeout = min(timeout or self.default_timeout, self.http_timeout)
        semaphore = asyncio.Semaphore(self.max_concurrency)
        owns_client = client is None
        http_client = client or httpx.AsyncClient(verify=True)
        try:
            raw = await asyncio.gather(
                *(
                    self._run_probe(http_client, semaphore, spec, variables, req_timeout)
                    for spec in probes
                ),
                return_exceptions=True,
            )
        finally:
            if owns_client:
                await http_client.aclose()

        findings = [item for item in raw if isinstance(item, Finding)]
        return self.build_result(
            findings,
            started_monotonic=started,
            message=f"Executed {len(probes)} non-OTP phone registration probe(s).",
        )
