"""Offline telephone metadata collector + optional authorized live carrier lookup.

Uses SIIG's native prefix database (`siig.core.phone_parser`) offline by default,
and optionally calls Twilio Lookup v2 or Numverify over HTTPS when configured.
"""

from __future__ import annotations

import time
import urllib.parse

import httpx

from siig.adapters.base import BaseAdapter, safe_http_get
from siig.schemas import AdapterResult, Finding, TargetInput

_INDIA_MERGED_CARRIERS: dict[str, str] = {
    "vodafone": "Vodafone (historical series — merged into Vi / Vodafone Idea)",
    "idea": "Idea (historical series — merged into Vi / Vodafone Idea)",
}


class PhoneMetaAdapter(BaseAdapter):
    """Extracts carrier, region, timezone, line type, and optional live MNP/carrier data."""

    name = "phone_meta"
    description = "Native Indian prefix & E.164 phone metadata + optional live carrier lookup"
    default_timeout = 15.0
    requires_network = False
    supported_entities = ("phone",)

    def __init__(
        self,
        *,
        twilio_account_sid: str | None = None,
        twilio_auth_token: str | None = None,
        numverify_api_key: str | None = None,
        offline: bool = False,
        opsec_hash_only: bool = False,
        http_timeout: float = 8.0,
    ) -> None:
        self.twilio_account_sid = twilio_account_sid
        self.twilio_auth_token = twilio_auth_token
        self.numverify_api_key = numverify_api_key
        self.offline = offline
        self.opsec_hash_only = opsec_hash_only
        self.http_timeout = http_timeout

    def is_applicable(self, target: TargetInput) -> bool:
        return target.phone is not None

    async def _lookup_twilio(
        self, client: httpx.AsyncClient, e164: str, timeout: float
    ) -> Finding:
        assert self.twilio_account_sid and self.twilio_auth_token
        encoded = urllib.parse.quote(e164, safe="")
        url = f"https://lookups.twilio.com/v2/PhoneNumbers/{encoded}?Fields=line_type_intelligence"
        try:
            response = await client.get(
                url,
                auth=(self.twilio_account_sid, self.twilio_auth_token),
                timeout=timeout,
            )
        except httpx.TimeoutException:
            return self.make_finding(
                entity_type="phone",
                platform="Twilio Lookup v2",
                exists=None,
                metadata={"outbound_exposure": "plaintext_phone_authorized_api"},
                error=f"timeout ({timeout:.1f}s)",
            )
        except httpx.RequestError as exc:
            return self.make_finding(
                entity_type="phone",
                platform="Twilio Lookup v2",
                exists=None,
                metadata={"outbound_exposure": "plaintext_phone_authorized_api"},
                error=f"network_error ({exc.__class__.__name__})",
            )

        if response.status_code == 404:
            return self.make_finding(
                entity_type="phone",
                platform="Twilio Lookup v2",
                exists=False,
                confidence=0.95,
                metadata={"outbound_exposure": "plaintext_phone_authorized_api"},
            )
        if response.status_code == 429:
            return self.make_finding(
                entity_type="phone",
                platform="Twilio Lookup v2",
                exists=None,
                metadata={"outbound_exposure": "plaintext_phone_authorized_api"},
                error="rate_limited",
            )
        if response.status_code != 200:
            return self.make_finding(
                entity_type="phone",
                platform="Twilio Lookup v2",
                exists=None,
                metadata={"outbound_exposure": "plaintext_phone_authorized_api"},
                error=f"http_{response.status_code}",
            )

        try:
            data = response.json()
            lti = data.get("line_type_intelligence") or {}
        except ValueError:
            return self.make_finding(
                entity_type="phone",
                platform="Twilio Lookup v2",
                exists=None,
                error="invalid_json",
            )

        return self.make_finding(
            entity_type="phone",
            platform="Twilio Lookup v2",
            exists=bool(data.get("valid")),
            confidence=0.96,
            metadata={
                "kind": "live_carrier_lookup",
                "outbound_exposure": "plaintext_phone_authorized_api",
                "valid": data.get("valid"),
                "country_code": data.get("country_code"),
                "carrier_name": lti.get("carrier_name"),
                "line_type": lti.get("type"),
                "mobile_country_code": lti.get("mobile_country_code"),
                "mobile_network_code": lti.get("mobile_network_code"),
            },
        )

    async def _lookup_numverify(
        self, client: httpx.AsyncClient, digits_full: str, timeout: float
    ) -> Finding:
        assert self.numverify_api_key
        params = urllib.parse.urlencode({"access_key": self.numverify_api_key, "number": digits_full})
        url = f"https://apilayer.net/api/validate?{params}"
        response, err = await safe_http_get(client, url, timeout=timeout)
        if err or response is None:
            return self.make_finding(
                entity_type="phone",
                platform="Numverify",
                exists=None,
                metadata={"outbound_exposure": "plaintext_phone_authorized_api"},
                error=err or "no_response",
            )
        if response.status_code == 429:
            return self.make_finding(
                entity_type="phone",
                platform="Numverify",
                exists=None,
                metadata={"outbound_exposure": "plaintext_phone_authorized_api"},
                error="rate_limited",
            )
        if response.status_code != 200:
            return self.make_finding(
                entity_type="phone",
                platform="Numverify",
                exists=None,
                metadata={"outbound_exposure": "plaintext_phone_authorized_api"},
                error=f"http_{response.status_code}",
            )
        try:
            data = response.json()
        except ValueError:
            return self.make_finding(
                entity_type="phone",
                platform="Numverify",
                exists=None,
                error="invalid_json",
            )
        if data.get("success") is False:
            msg = (data.get("error") or {}).get("info") or "api_error"
            return self.make_finding(
                entity_type="phone",
                platform="Numverify",
                exists=None,
                error=str(msg),
            )
        return self.make_finding(
            entity_type="phone",
            platform="Numverify",
            exists=bool(data.get("valid")),
            confidence=0.9,
            metadata={
                "kind": "live_carrier_lookup",
                "outbound_exposure": "plaintext_phone_authorized_api",
                "valid": data.get("valid"),
                "carrier": data.get("carrier"),
                "location": data.get("location"),
                "line_type": data.get("line_type"),
                "country_name": data.get("country_name"),
            },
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

        phone = target.phone
        notes: list[str] = []
        carrier_display = phone.carrier or "unknown"
        if phone.region_code == "IN":
            if phone.carrier:
                carrier_display = _INDIA_MERGED_CARRIERS.get(
                    phone.carrier.strip().lower(), phone.carrier
                )
                notes.append(
                    "Original numbering-series allocation only; Mobile Number Portability (MNP) "
                    "in India means current operator may differ. Configure Twilio Lookup or Numverify for live checks."
                )
        if not phone.is_valid:
            notes.append("Number is structurally possible but did not pass strict validity checks.")

        findings: list[Finding] = [
            self.make_finding(
                entity_type="phone",
                platform="siig_phone_parser",
                exists=None,
                confidence=0.95 if phone.is_valid else 0.6,
                metadata={
                    "kind": "phone_metadata",
                    "outbound_exposure": "none_offline",
                    "e164": phone.e164,
                    "international": phone.international,
                    "national": phone.national,
                    "rfc3966": phone.rfc3966,
                    "country_code": f"+{phone.country_code}",
                    "region_code": phone.region_code or "unknown",
                    "location": phone.location or "unknown",
                    "carrier": carrier_display,
                    "mnp_verified": False,
                    "line_type": phone.line_type,
                    "timezones": phone.timezones,
                    "is_valid": phone.is_valid,
                    "is_possible": phone.is_possible,
                    "notes": notes,
                },
            )
        ]

        live_enabled = not self.offline and not self.opsec_hash_only
        has_twilio = bool(self.twilio_account_sid and self.twilio_auth_token)
        has_numverify = bool(self.numverify_api_key)
        if live_enabled and (has_twilio or has_numverify):
            req_timeout = min(timeout or self.default_timeout, self.http_timeout)
            owns_client = client is None
            http_client = client or httpx.AsyncClient(verify=True)
            try:
                if has_twilio:
                    findings.append(await self._lookup_twilio(http_client, phone.e164, req_timeout))
                elif has_numverify:
                    digits_full = f"{phone.country_code}{phone.national_number}"
                    findings.append(await self._lookup_numverify(http_client, digits_full, req_timeout))
            finally:
                if owns_client:
                    await http_client.aclose()

        summary = f"{phone.e164} ({phone.region_code or '??'}, {phone.line_type})"
        return self.build_result(findings, started_monotonic=started, message=summary)
