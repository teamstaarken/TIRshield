"""Clean-room phone footprint hashes and unverified public deep-link pivots.

Never scrapes login/password-reset flows or uses private mobile SDK keys.
"""

from __future__ import annotations

import hashlib
import time

import httpx

from siig.adapters.base import BaseAdapter
from siig.schemas import AdapterResult, Finding, TargetInput


class PhoneFootprintAdapter(BaseAdapter):
    """Produces safe format hashes and unverified manual messaging lookup links."""

    name = "phone_footprint"
    description = "Phone format hashes and unverified public lookup deep-links (offline)"
    default_timeout = 5.0
    requires_network = False
    supported_entities = ("phone",)

    def is_applicable(self, target: TargetInput) -> bool:
        return target.phone is not None

    async def collect(
        self,
        target: TargetInput,
        *,
        client: httpx.AsyncClient | None = None,
        timeout: float | None = None,
    ) -> AdapterResult:
        started = time.monotonic()
        if target.phone is None:
            return self.build_result([], started_monotonic=started, forced_status="skipped", message="No phone target.")

        phone = target.phone
        digits_full = f"{phone.country_code}{phone.national_number}"
        e164_bytes = phone.e164.encode("utf-8")
        digits_bytes = digits_full.encode("utf-8")

        findings: list[Finding] = [
            self.make_finding(
                entity_type="phone",
                platform="phone_indicator_hashes",
                exists=None,
                confidence=1.0,
                metadata={
                    "kind": "indicator_hashes",
                    "e164_sha256": hashlib.sha256(e164_bytes).hexdigest(),
                    "e164_sha1": hashlib.sha1(e164_bytes).hexdigest(),
                    "digits_sha256": hashlib.sha256(digits_bytes).hexdigest(),
                    "formats": {
                        "e164": phone.e164,
                        "digits_only": digits_full,
                        "national_digits": phone.national_number,
                    },
                    "note": "Non-reversible hashes for correlating internal intel/breach lists offline.",
                },
            ),
            self.make_finding(
                entity_type="phone",
                platform="WhatsApp (manual link)",
                exists=None,
                url=f"https://wa.me/{digits_full}",
                confidence=0.0,
                metadata={
                    "kind": "reference_link",
                    "verified": False,
                    "note": "Public wa.me deep-link only — SIIG does not probe WhatsApp registration.",
                },
            ),
            self.make_finding(
                entity_type="phone",
                platform="Telegram (manual link)",
                exists=None,
                url=f"https://t.me/+{digits_full}",
                confidence=0.0,
                metadata={
                    "kind": "reference_link",
                    "verified": False,
                    "note": "Public t.me deep-link only — SIIG does not probe Telegram registration.",
                },
            ),
        ]

        if phone.region_code == "IN":
            first_digit = phone.national_number[0] if phone.national_number else ""
            in_mobile_series = len(phone.national_number) == 10 and first_digit in {"6", "7", "8", "9"}
            findings.append(
                self.make_finding(
                    entity_type="phone",
                    platform="india_numbering_plan",
                    exists=None,
                    confidence=0.85,
                    metadata={
                        "kind": "regional_check",
                        "country": "India (+91)",
                        "matches_mobile_series_6_to_9": in_mobile_series,
                        "length_digits": len(phone.national_number),
                        "note": (
                            "Indian mobile numbers allocated under TRAI/DoT typically begin with 6, 7, 8, or 9."
                        ),
                    },
                )
            )

        return self.build_result(
            findings,
            started_monotonic=started,
            message="Generated offline indicator hashes and unverified manual lookup links.",
        )
