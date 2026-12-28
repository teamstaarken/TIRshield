"""Offline & online wireless CVE/KEV/EPSS/MITRE ATT&CK intelligence with Ed25519 signed updates."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import Path
from typing import Any

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from ..core.models import ValidationStatus
from ..core.storage import TIRwifiStorage

_DEFAULT_BUNDLE_PATH = Path(__file__).resolve().parent.parent / "data" / "cve_offline_bundle.json"


def parse_version_tuple(version_str: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", version_str or "")
    return tuple(int(n) for n in nums[:5])


def version_in_range(version: str, min_ver: str, max_ver: str) -> bool:
    vt = parse_version_tuple(version)
    mint = parse_version_tuple(min_ver)
    maxt = parse_version_tuple(max_ver)
    if not vt or not mint or not maxt:
        return False
    width = max(len(vt), len(mint), len(maxt))
    v_p = vt + (0,) * (width - len(vt))
    min_p = mint + (0,) * (width - len(mint))
    max_p = maxt + (0,) * (width - len(maxt))
    return min_p <= v_p <= max_p


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


class CVEIntelManager:
    """Manages local SQLite CVE/KEV/EPSS intelligence, strict matching, and Ed25519 signed bundles."""

    def __init__(self, storage: TIRwifiStorage | None = None, bundle_path: Path | None = None) -> None:
        self.storage = storage
        self.bundle_path = Path(bundle_path or _DEFAULT_BUNDLE_PATH)
        self._cves: list[dict[str, Any]] = []
        self._eol: list[dict[str, Any]] = []
        self._krack_advisories: list[dict[str, Any]] = []
        self._bundle_version: str = "2026.12.2"
        self._load_initial()

    def _load_initial(self) -> None:
        if self.bundle_path.exists():
            raw = json.loads(self.bundle_path.read_text(encoding="utf-8"))
            self._bundle_version = str(raw.get("bundle_version", self._bundle_version))
            self._cves = list(raw.get("cves", []))
            self._eol = list(raw.get("eol_products", []))
            self._krack_advisories = list(raw.get("vendor_krack_advisories", []))

        if self.storage is not None:
            stored = self.storage.list_cve_records()
            if stored:
                merged = {c["cve_id"]: c for c in self._cves}
                for item in stored:
                    # Prefer enriched default fields if stored lacks kev_listed
                    if "kev_listed" in item or item["cve_id"] not in merged:
                        merged[item["cve_id"]] = item
                self._cves = list(merged.values())
            elif self._cves:
                self.storage.upsert_cve_records(self._cves)

    @property
    def bundle_version(self) -> str:
        return self._bundle_version

    def list_cves(self) -> list[dict[str, Any]]:
        return list(self._cves)

    def match_firmware_cves(
        self,
        *,
        vendor: str,
        product: str,
        firmware_version: str,
        chipset: str = "",
    ) -> list[dict[str, Any]]:
        """Strict match requiring vendor, product, AND firmware version (prevents generic banner FPs)."""
        if not vendor or not product or not firmware_version or firmware_version.lower() == "unknown":
            return []
        v_low = vendor.strip().lower()
        p_low = product.strip().lower()
        matches: list[dict[str, Any]] = []
        for cve in self._cves:
            if cve.get("category") not in ("firmware", "bluetooth_firmware"):
                continue
            cv_vendor = str(cve.get("vendor", "")).lower()
            cv_prod = str(cve.get("product", "")).lower()
            if cv_vendor in v_low or v_low in cv_vendor:
                if cv_prod in p_low or p_low in cv_prod:
                    if chipset and cve.get("chipset") and str(cve["chipset"]).lower() not in chipset.lower():
                        continue
                    if version_in_range(
                        firmware_version,
                        str(cve.get("min_version", "")),
                        str(cve.get("max_version", "")),
                    ):
                        item = dict(cve)
                        item["validation_status"] = ValidationStatus.CONFIRMED_AFFECTED
                        matches.append(item)
        return matches

    def match_protocol_cve(self, condition: str, *, verified_evidence: bool = False) -> list[dict[str, Any]]:
        """Match 802.11/RADIUS/Bluetooth protocol advisories accurately without overclaiming."""
        matches: list[dict[str, Any]] = []
        for cve in self._cves:
            if cve.get("protocol_condition") == condition:
                item = dict(cve)
                # Protocol conditions without firmware/implementation confirmation stay Potentially Affected
                item["validation_status"] = (
                    ValidationStatus.CONFIRMED_AFFECTED if verified_evidence else ValidationStatus.POTENTIALLY_AFFECTED
                )
                matches.append(item)
        return matches

    def check_eol(self, *, vendor: str, product: str) -> dict[str, Any] | None:
        if not vendor or not product:
            return None
        v_low, p_low = vendor.strip().lower(), product.strip().lower()
        for eol in self._eol:
            ev = str(eol.get("vendor", "")).lower()
            ep = str(eol.get("product", "")).lower()
            if (ev in v_low or v_low in ev) and (ep in p_low or p_low in ep):
                return dict(eol)
        return None

    def evaluate_krack_applicability(
        self,
        *,
        vendor: str = "",
        product: str = "",
        firmware_version: str = "",
    ) -> dict[str, Any]:
        """Issue 3: Evaluate CVE-2017-13077 applicability strictly from manufacturer, model & firmware version."""
        v_clean = (vendor or "").strip()
        p_clean = (product or "").strip()
        fw_clean = (firmware_version or "").strip()
        if not v_clean or v_clean.lower().startswith("unknown") or not fw_clean or fw_clean.lower() == "unknown":
            return {
                "patch_status": "Unverified",
                "validation_status": ValidationStatus.UNVERIFIED,
                "advisory_id": "CERT-VU-228519",
                "affected_component": "WPA2 4-Way Handshake / PeerKey Stack",
                "reason": "Manufacturer, exact hardware/software model, or firmware patch level is unknown.",
            }
        v_low, p_low = v_clean.lower(), p_clean.lower()
        for adv in self._krack_advisories:
            av = str(adv.get("vendor", "")).lower()
            ap_prod = str(adv.get("product", "")).lower()
            if (av in v_low or v_low in av) and (not p_low or ap_prod in p_low or p_low in ap_prod):
                if version_in_range(fw_clean, str(adv["min_version"]), str(adv["max_version"])):
                    return {
                        "patch_status": "Vulnerable",
                        "validation_status": ValidationStatus.CONFIRMED_AFFECTED,
                        "advisory_id": str(adv["advisory_id"]),
                        "fixed_version": str(adv.get("fixed_version", "")),
                        "affected_component": str(adv.get("affected_component", "WPA2 Stack")),
                        "reason": (
                            f"Confirmed firmware '{fw_clean}' within vulnerable KRACK range "
                            f"[{adv['min_version']}, {adv['max_version']}] (fixed in {adv.get('fixed_version')}+)."
                        ),
                    }
                return {
                    "patch_status": "Patched",
                    "validation_status": ValidationStatus.MITIGATED,
                    "advisory_id": str(adv["advisory_id"]),
                    "fixed_version": str(adv.get("fixed_version", "")),
                    "affected_component": str(adv.get("affected_component", "WPA2 Stack")),
                    "reason": f"Firmware '{fw_clean}' exceeds affected KRACK range <= {adv['max_version']}.",
                }
        return {
            "patch_status": "Unverified",
            "validation_status": ValidationStatus.UNVERIFIED,
            "advisory_id": "CERT-VU-228519",
            "affected_component": "WPA2 4-Way Handshake / PeerKey Stack",
            "reason": f"Firmware '{fw_clean}' on '{v_clean} {p_clean}' has no confirmed offline vendor KRACK advisory entry.",
        }

    @staticmethod
    def sign_bundle_file(bundle_path: Path, private_key_pem: bytes) -> Path:
        """Sign an offline intel or application update bundle with Ed25519."""
        raw = json.loads(Path(bundle_path).read_text(encoding="utf-8"))
        payload = {k: v for k, v in raw.items() if k != "signature"}
        priv = serialization.load_pem_private_key(private_key_pem, password=None)
        assert isinstance(priv, ed25519.Ed25519PrivateKey)
        pub_pem = priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")
        canonical = _canonical_json(payload)
        sig = base64.b64encode(priv.sign(canonical)).decode("ascii")
        raw["signature"] = {
            "algorithm": "Ed25519",
            "sha256": hashlib.sha256(canonical).hexdigest(),
            "public_key_pem": pub_pem,
            "signature_b64": sig,
        }
        Path(bundle_path).write_text(json.dumps(raw, indent=2), encoding="utf-8")
        return Path(bundle_path)

    @staticmethod
    def verify_signed_bundle(raw: dict[str, Any], trusted_public_key_pem: str | None = None) -> tuple[bool, str]:
        sig_block = raw.get("signature")
        if not isinstance(sig_block, dict):
            return False, "Missing Ed25519 signature block."
        payload = {k: v for k, v in raw.items() if k != "signature"}
        canonical = _canonical_json(payload)
        if hashlib.sha256(canonical).hexdigest() != sig_block.get("sha256"):
            return False, "Bundle payload SHA-256 mismatch."
        pub_pem = trusted_public_key_pem or sig_block.get("public_key_pem", "")
        try:
            pub = serialization.load_pem_public_key(pub_pem.encode("ascii"))
            assert isinstance(pub, ed25519.Ed25519PublicKey)
            pub.verify(base64.b64decode(sig_block["signature_b64"]), canonical)
            return True, "Ed25519 bundle signature valid."
        except (InvalidSignature, Exception) as exc:
            return False, f"Invalid bundle signature: {exc}"

    def import_bundle_file(
        self,
        path: Path,
        *,
        require_signature: bool = False,
        trusted_public_key_pem: str | None = None,
    ) -> int:
        """Offline import of CVE intelligence bundle JSON with optional mandatory Ed25519 verification."""
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        if require_signature or "signature" in raw:
            ok, msg = self.verify_signed_bundle(raw, trusted_public_key_pem=trusted_public_key_pem)
            if not ok:
                raise ValueError(f"Rejected intelligence bundle '{path}': {msg}")

        cves = list(raw.get("cves", []))
        if self.storage is not None and cves:
            self.storage.upsert_cve_records(cves)
        merged = {c["cve_id"]: c for c in self._cves}
        for c in cves:
            merged[c["cve_id"]] = c
        self._cves = list(merged.values())
        return len(cves)

    def sync_nvd_online(
        self,
        keyword: str = "wireless access point",
        *,
        timeout: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ) -> int:
        """Optional online NVD CVE 2.0 API sync when internet connectivity is explicitly available."""
        url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        with httpx.Client(timeout=timeout, transport=transport) as client:
            resp = client.get(url, params={"keywordSearch": keyword, "resultsPerPage": 20})
            resp.raise_for_status()
            data = resp.json()

        imported: list[dict[str, Any]] = []
        for vuln in data.get("vulnerabilities", []):
            cve_obj = vuln.get("cve", {})
            cve_id = cve_obj.get("id", "")
            if not cve_id:
                continue
            descs = [d.get("value", "") for d in cve_obj.get("descriptions", []) if d.get("lang") == "en"]
            metrics = cve_obj.get("metrics", {}).get("cvssMetricV31", [])
            cvss_data = metrics[0].get("cvssData", {}) if metrics else {}
            imported.append(
                {
                    "cve_id": cve_id,
                    "category": "nvd_synced",
                    "vendor": "NVD",
                    "product": keyword,
                    "min_version": "0.0.0",
                    "max_version": "0.0.0",
                    "cvss_score": float(cvss_data.get("baseScore", 0.0)),
                    "cvss_vector": str(cvss_data.get("vectorString", "")),
                    "cwe": "CWE-16",
                    "kev_listed": False,
                    "title": f"{cve_id} Wireless Advisory",
                    "description": descs[0] if descs else cve_id,
                    "remediation": "Verify vendor advisory and firmware applicability before patching.",
                    "references": [f"https://nvd.nist.gov/vuln/detail/{cve_id}"],
                }
            )
        if self.storage is not None and imported:
            self.storage.upsert_cve_records(imported)
        merged = {c["cve_id"]: c for c in self._cves}
        for c in imported:
            merged[c["cve_id"]] = c
        self._cves = list(merged.values())
        return len(imported)

    def sync_kev_online(
        self,
        *,
        timeout: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ) -> int:
        """Optional online CISA Known Exploited Vulnerabilities (KEV) enrichment sync."""
        url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        with httpx.Client(timeout=timeout, transport=transport) as client:
            resp = client.get(url)
            resp.raise_for_status()
            kev_data = resp.json()
        kev_ids = {v.get("cveID") for v in kev_data.get("vulnerabilities", []) if v.get("cveID")}
        updated = 0
        for cve in self._cves:
            if cve.get("cve_id") in kev_ids and not cve.get("kev_listed"):
                cve["kev_listed"] = True
                updated += 1
        if self.storage is not None and updated:
            self.storage.upsert_cve_records(self._cves)
        return updated

    def sync_epss_online(
        self,
        *,
        cve_ids: list[str] | None = None,
        timeout: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ) -> int:
        """Optional online FIRST.org EPSS probability enrichment sync for tracked CVEs."""
        targets = cve_ids or [str(c.get("cve_id", "")) for c in self._cves if c.get("cve_id")]
        if not targets:
            return 0
        url = "https://api.first.org/data/v1/epss"
        with httpx.Client(timeout=timeout, transport=transport) as client:
            resp = client.get(url, params={"cve": ",".join(targets[:100])})
            resp.raise_for_status()
            payload = resp.json()

        epss_map = {str(r.get("cve")): float(r.get("epss", 0.0)) for r in payload.get("data", []) if r.get("cve")}
        updated = 0
        for cve in self._cves:
            cid = str(cve.get("cve_id", ""))
            if cid in epss_map:
                cve["epss_score"] = epss_map[cid]
                updated += 1
        if self.storage is not None and updated:
            self.storage.upsert_cve_records(self._cves)
        return updated

    def import_signed_advisory_or_benchmark_feed(
        self,
        raw: dict[str, Any],
        *,
        require_signature: bool = True,
        trusted_public_key_pem: str | None = None,
    ) -> dict[str, Any]:
        """Validate & ingest a signed vendor advisory, CVE, or wireless benchmark pack."""
        if require_signature or "signature" in raw:
            ok, msg = self.verify_signed_bundle(raw, trusted_public_key_pem=trusted_public_key_pem)
            if not ok:
                raise ValueError(f"Rejected unsigned/invalid advisory or benchmark feed: {msg}")
        cves = list(raw.get("cves", [])) + list(raw.get("vendor_advisories", []))
        if self.storage is not None and cves:
            self.storage.upsert_cve_records(cves)
        merged = {c["cve_id"]: c for c in self._cves if "cve_id" in c}
        for c in cves:
            if "cve_id" in c:
                merged[c["cve_id"]] = c
        self._cves = list(merged.values())
        return {
            "feed_version": str(raw.get("bundle_version") or raw.get("version") or "unknown"),
            "advisories_imported": len(cves),
            "benchmarks_included": len(raw.get("benchmarks", {})),
        }

    def sync_advisory_feed_online(
        self,
        feed_url: str,
        *,
        require_signature: bool = True,
        trusted_public_key_pem: str | None = None,
        timeout: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ) -> dict[str, Any]:
        """Fetch an online signed vendor advisory or benchmark feed via HTTPS."""
        with httpx.Client(timeout=timeout, transport=transport) as client:
            resp = client.get(feed_url)
            resp.raise_for_status()
            raw = resp.json()
        return self.import_signed_advisory_or_benchmark_feed(
            raw,
            require_signature=require_signature,
            trusted_public_key_pem=trusted_public_key_pem,
        )
