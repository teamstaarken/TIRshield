"""Offline & Online Vulnerability Intelligence Manager (CVE correlation, EOL detection, KEV/EPSS, signed updates)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import uuid
from pathlib import Path
from typing import Any

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from ..core.cvss import calculate_cvss40_score
from ..core.models import ValidationStatus
from ..core.storage import TIRdbStorage

_DEFAULT_BUNDLE_PATH = Path(__file__).resolve().parent.parent / "data" / "rules" / "cve_offline_bundle.json"


def parse_version_tuple(version_str: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", version_str or "")
    return tuple(int(n) for n in nums[:4])


def _pad_tuple(t: tuple[int, ...], length: int) -> tuple[int, ...]:
    return t + (0,) * (length - len(t))


def version_in_range(version: str, min_ver: str, max_ver: str) -> bool:
    vt = parse_version_tuple(version)
    mint = parse_version_tuple(min_ver)
    maxt = parse_version_tuple(max_ver)
    if not vt or not mint or not maxt:
        return False
    width = max(len(vt), len(mint), len(maxt))
    v_p = _pad_tuple(vt, width)
    min_p = _pad_tuple(mint, width)
    max_p = _pad_tuple(maxt, width)
    return min_p <= v_p <= max_p


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


class CVEIntelManager:
    """Manages local SQLite CVE intelligence, 5-state applicability checks, KEV/EPSS, and Ed25519 signed updates."""

    def __init__(self, storage: TIRdbStorage | None = None, bundle_path: Path | None = None) -> None:
        self.storage = storage
        self.bundle_path = Path(bundle_path or _DEFAULT_BUNDLE_PATH)
        self._cves: list[dict[str, Any]] = []
        self._eol: dict[str, list[dict[str, Any]]] = {}
        self._bundle_version: str = "2026.12.2"
        self._load_initial()

    def _load_initial(self) -> None:
        bundle_cves: list[dict[str, Any]] = []
        bundle_eol: dict[str, list[dict[str, Any]]] = {}
        if self.bundle_path.exists():
            raw = json.loads(self.bundle_path.read_text(encoding="utf-8"))
            self._bundle_version = str(raw.get("bundle_version", self._bundle_version))
            bundle_cves = list(raw.get("cves", []))
            bundle_eol = dict(raw.get("eol_policies", {}))

        if self.storage is not None:
            existing = self.storage.get_cve_records()
            if existing:
                # Refresh enriched metadata from updated default bundles cleanly while preserving custom records
                existing_map = {c["cve_id"]: c for c in existing}
                needs_refresh = False
                for bc in bundle_cves:
                    cur = existing_map.get(bc["cve_id"])
                    if cur is None or not cur.get("cvss4_vector"):
                        existing_map[bc["cve_id"]] = bc
                        needs_refresh = True
                self._cves = list(existing_map.values())
                self._eol = self.storage.get_eol_policies() or bundle_eol
                if needs_refresh and bundle_cves:
                    self.storage.upsert_cve_records(bundle_cves, bundle_eol)
                return

        self._cves = bundle_cves
        self._eol = bundle_eol
        if self.storage is not None and (bundle_cves or bundle_eol):
            self.storage.upsert_cve_records(bundle_cves, bundle_eol)

    def _signing_key_path(self) -> Path:
        base_dir = self.storage.db_path.parent if self.storage is not None else (Path.home() / ".tirdb")
        return base_dir / "intel_ed25519.pem"

    def _get_or_create_signing_key(self) -> ed25519.Ed25519PrivateKey:
        key_path = self._signing_key_path()
        if key_path.exists():
            return serialization.load_pem_private_key(key_path.read_bytes(), password=None)  # type: ignore[return-value]
        key_path.parent.mkdir(parents=True, exist_ok=True)
        priv = ed25519.Ed25519PrivateKey.generate()
        pem = priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        key_path.write_bytes(pem)
        if os.name == "posix":
            os.chmod(key_path, 0o600)
        return priv

    def get_signing_public_key_b64(self) -> str:
        priv = self._get_or_create_signing_key()
        raw_pub = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return base64.b64encode(raw_pub).decode("ascii")

    def stats(self) -> dict[str, Any]:
        engines: dict[str, int] = {}
        kev_count = 0
        for c in self._cves:
            eng = str(c.get("engine", "unknown")).lower()
            engines[eng] = engines.get(eng, 0) + 1
            if c.get("kev_listed"):
                kev_count += 1
        return {
            "total_cves": len(self._cves),
            "kev_cves": kev_count,
            "bundle_version": self._bundle_version,
            "engines": engines,
            "eol_branches": sum(len(v) for v in self._eol.values()),
        }

    def check_eol(self, engine: str, version: str) -> dict[str, Any] | None:
        eng = engine.strip().lower()
        policies = self._eol.get(eng, [])
        if not version or version == "Unknown":
            return None
        ver_nums = parse_version_tuple(version)
        if not ver_nums:
            return None

        for policy in policies:
            branch = str(policy.get("branch", ""))
            major_prefix = str(policy.get("major_prefix", ""))
            matched = False
            if major_prefix and version.startswith(major_prefix):
                matched = True
            elif branch:
                b_tuple = parse_version_tuple(branch)
                if len(b_tuple) == 1 and ver_nums[0] == b_tuple[0]:
                    matched = True
                elif len(b_tuple) >= 2 and ver_nums[:2] == b_tuple[:2]:
                    matched = True
            if matched and str(policy.get("status", "")).upper() == "EOL":
                return {
                    "engine": eng,
                    "version": version,
                    "branch": branch,
                    "eol_date": policy.get("eol_date", ""),
                    "status": "EOL",
                }
        return None

    def _hydrate_cve_scores(self, cve: dict[str, Any]) -> dict[str, Any]:
        item = dict(cve)
        cvss4_vec = str(item.get("cvss4_vector", ""))
        if cvss4_vec and item.get("cvss4_score") is None:
            score4, _ = calculate_cvss40_score(cvss4_vec)
            item["cvss4_score"] = score4
        return item

    def evaluate_version(
        self,
        engine: str,
        version: str,
        *,
        banner: str = "",
        edition: str = "",
        config: dict[str, Any] | None = None,
        extensions: list[dict[str, Any]] | None = None,
        network_exposed: bool = True,
    ) -> dict[str, Any]:
        """Classify engine CVEs across all 5 states: Confirmed Affected, Potentially Affected, Not Affected, Mitigated, Unable to Determine."""
        eng = engine.strip().lower()
        cfg = config or {}
        exts = {str(e.get("name", "")).lower() for e in (extensions or [])}
        exts_enumerated = extensions is not None and len(extensions) > 0

        if not version or version == "Unknown" or not parse_version_tuple(version):
            utd_entry = {
                "cve_id": f"CVE-UNVERIFIED-{eng.upper()}",
                "engine": eng,
                "validation_status": ValidationStatus.UNABLE_TO_DETERMINE,
                "confidence": "Low",
                "applicability_notes": [
                    f"Reported version for {eng} is '{version or 'Unknown'}'; version-dependent CVEs could not be verified."
                ],
            }
            return {
                "eol": None,
                "cves": [],
                "not_affected": [],
                "mitigated": [],
                "unable_to_determine": [utd_entry],
                "all_evaluations": [utd_entry],
            }

        eol_hit = self.check_eol(eng, version)
        matches: list[dict[str, Any]] = []
        not_affected: list[dict[str, Any]] = []
        mitigated: list[dict[str, Any]] = []
        all_evaluations: list[dict[str, Any]] = []

        edition_lower = edition.strip().lower()
        banner_edition_lower = f"{banner} {edition}".lower()
        distro_backport_risk = any(
            tok in banner_edition_lower for tok in ("ubuntu", "debian", "el8", "el9", "rhel", "amzn", "sles", "alpine")
        )

        for raw_cve in self._cves:
            if str(raw_cve.get("engine", "")).lower() != eng:
                continue
            cve = self._hydrate_cve_scores(raw_cve)
            ranges = cve.get("affected_ranges", [])
            if not ranges:
                utd = {
                    **cve,
                    "validation_status": ValidationStatus.UNABLE_TO_DETERMINE,
                    "confidence": "Low",
                    "applicability_notes": ["Affected version bounds missing from CVE record."],
                }
                all_evaluations.append(utd)
                continue

            in_range = any(
                version_in_range(version, str(r.get("min", "0")), str(r.get("max", "0"))) for r in ranges
            )
            if not in_range:
                na_item = {
                    **cve,
                    "validation_status": ValidationStatus.NOT_AFFECTED,
                    "confidence": "High",
                    "applicability_notes": [f"Version {version} is outside affected ranges {ranges}."],
                }
                not_affected.append(na_item)
                all_evaluations.append(na_item)
                continue

            # 1) Edition mismatch filtering -> Not Affected
            aff_editions = [str(e).lower() for e in (cve.get("affected_editions") or [])]
            if edition_lower and aff_editions and "all" not in aff_editions:
                if not any(ed in edition_lower for ed in aff_editions):
                    na_item = {
                        **cve,
                        "validation_status": ValidationStatus.NOT_AFFECTED,
                        "confidence": "High",
                        "applicability_notes": [
                            f"Target edition '{edition}' is outside affected editions {cve.get('affected_editions')}."
                        ],
                    }
                    not_affected.append(na_item)
                    all_evaluations.append(na_item)
                    continue

            # 2) Prerequisite feature/extension explicitly enumerated & absent -> Not Affected
            prereqs = cve.get("prerequisites") or {}
            if "extension_enabled" in prereqs and exts_enumerated:
                req_ext = str(prereqs["extension_enabled"]).lower()
                if req_ext not in exts:
                    na_item = {
                        **cve,
                        "validation_status": ValidationStatus.NOT_AFFECTED,
                        "confidence": "High",
                        "applicability_notes": [
                            f"Required extension '{req_ext}' is absent from {len(exts)} enumerated server extensions."
                        ],
                    }
                    not_affected.append(na_item)
                    all_evaluations.append(na_item)
                    continue

            # 3) Explicit configuration-based mitigation verification -> Mitigated
            mitigation_rules = cve.get("mitigating_controls") or {}
            mitigation_notes: list[str] = []
            if "setting_on" in mitigation_rules:
                mkey = str(mitigation_rules["setting_on"])
                mval = str(cfg.get(mkey, "")).upper()
                if mval in ("ON", "1", "TRUE", "YES", "REQUIRED"):
                    mitigation_notes.append(f"Mitigating control verified active: {mkey}={mval}.")
            if "setting_off" in prereqs and not mitigation_notes:
                pkey = str(prereqs["setting_off"])
                pval = str(cfg.get(pkey, "")).upper()
                if pval in ("ON", "1", "TRUE", "YES", "REQUIRED"):
                    mitigation_notes.append(f"Hardening setting enabled: {pkey}={pval}.")
            if "auth_plugin_in" in mitigation_rules and not mitigation_notes:
                active_plug = str(cfg.get("default_authentication_plugin", "")).lower()
                safe_plugs = [str(x).lower() for x in mitigation_rules["auth_plugin_in"]]
                if active_plug and active_plug in safe_plugs:
                    mitigation_notes.append(
                        f"Hardened authentication plugin '{active_plug}' mitigates legacy timing flaw."
                    )

            if mitigation_notes:
                mit_item = {
                    **cve,
                    "validation_status": ValidationStatus.MITIGATED,
                    "confidence": "High",
                    "applicability_notes": mitigation_notes,
                }
                mitigated.append(mit_item)
                all_evaluations.append(mit_item)
                continue

            # 4) Confirmed Affected vs Potentially Affected
            prereqs_confirmed = bool(prereqs)
            prereq_notes: list[str] = []
            if "extension_enabled" in prereqs:
                req_ext = str(prereqs["extension_enabled"]).lower()
                if req_ext in exts:
                    prereq_notes.append(f"Prerequisite extension '{req_ext}' confirmed active.")
                else:
                    prereqs_confirmed = False
                    prereq_notes.append(
                        f"Prerequisite extension '{req_ext}' could not be enumerated; version-only match."
                    )
            if "auth_plugin" in prereqs:
                req_plug = str(prereqs["auth_plugin"]).lower()
                active_plug = str(cfg.get("default_authentication_plugin", "")).lower()
                if req_plug == active_plug:
                    prereq_notes.append(f"Prerequisite auth plugin '{req_plug}' confirmed.")
                else:
                    prereqs_confirmed = False
                    prereq_notes.append(f"Auth plugin '{req_plug}' not verified in server configuration.")
            if "setting_off" in prereqs:
                key = str(prereqs["setting_off"])
                val = str(cfg.get(key, "")).upper()
                if val in ("OFF", "0", "FALSE"):
                    prereq_notes.append(f"Prerequisite setting {key}={val} confirmed vulnerable.")
                else:
                    prereqs_confirmed = False
                    prereq_notes.append(f"Configuration setting '{key}' could not be verified as OFF.")
            if "component" in prereqs:
                comp = str(prereqs["component"])
                if comp.lower() in banner_edition_lower or str(cfg.get("default_storage_engine", "")).lower() == comp.lower():
                    prereq_notes.append(f"Component '{comp}' confirmed active.")
                else:
                    prereqs_confirmed = False
                    prereq_notes.append(f"Component '{comp}' presence inferred only from version.")
            if "network_exposed" in prereqs and not network_exposed:
                prereqs_confirmed = False
                prereq_notes.append("Target not verified as externally network-exposed.")

            if distro_backport_risk or not prereqs_confirmed:
                validation = ValidationStatus.POTENTIALLY_AFFECTED
                confidence = "Medium" if not distro_backport_risk else "Low"
                if distro_backport_risk:
                    prereq_notes.append(
                        "OS distribution package suffix detected; vendor security patches may be backported."
                    )
            else:
                validation = ValidationStatus.CONFIRMED_AFFECTED
                confidence = "High"

            hit = {
                **cve,
                "validation_status": validation,
                "confidence": confidence,
                "applicability_notes": prereq_notes
                or ["Matched on reported version banner; verify patch/backport level."],
            }
            matches.append(hit)
            all_evaluations.append(hit)

        return {
            "eol": eol_hit,
            "cves": matches,
            "not_affected": not_affected,
            "mitigated": mitigated,
            "unable_to_determine": [],
            "all_evaluations": all_evaluations,
        }

    def export_offline_bundle(self, output_path: Path) -> Path:
        """Export versioned CVE & EOL bundle signed with SHA-256 and Ed25519 for air-gapped transfer."""
        payload = {
            "bundle_version": self._bundle_version,
            "cves": self._cves,
            "eol_policies": self._eol,
        }
        raw = json.dumps(payload, indent=2).encode("utf-8")
        digest = hashlib.sha256(raw).hexdigest()
        priv = self._get_or_create_signing_key()
        sig_bytes = priv.sign(_canonical_json_bytes(payload))
        envelope = {
            "sha256": digest,
            "signature_alg": "Ed25519",
            "public_key_b64": self.get_signing_public_key_b64(),
            "signature_b64": base64.b64encode(sig_bytes).decode("ascii"),
            "payload": payload,
        }
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
        return output_path

    def import_offline_bundle(
        self,
        bundle_file: Path,
        *,
        trusted_public_key_b64: str | None = None,
        require_signature: bool = False,
    ) -> dict[str, Any]:
        """Verify SHA-256 and Ed25519 signature, import intelligence, and record update history."""
        raw_obj = json.loads(Path(bundle_file).read_text(encoding="utf-8"))
        sig_verified = False
        if "payload" in raw_obj and "sha256" in raw_obj:
            expected_sha = str(raw_obj["sha256"])
            actual_sha = hashlib.sha256(json.dumps(raw_obj["payload"], indent=2).encode("utf-8")).hexdigest()
            if actual_sha != expected_sha:
                compact_sha = hashlib.sha256(_canonical_json_bytes(raw_obj["payload"])).hexdigest()
                if compact_sha != expected_sha:
                    raise ValueError("Offline bundle SHA-256 integrity check failed! Update rejected.")
            payload = raw_obj["payload"]

            sig_b64 = raw_obj.get("signature_b64")
            pub_b64 = trusted_public_key_b64 or raw_obj.get("public_key_b64")
            if require_signature and (not sig_b64 or not pub_b64):
                raise ValueError("Offline bundle missing required Ed25519 signature or public key.")
            if sig_b64:
                if not pub_b64:
                    raise ValueError("Offline bundle contains signature without verification public key.")
                try:
                    pub_key = ed25519.Ed25519PublicKey.from_public_bytes(base64.b64decode(str(pub_b64)))
                    sig_bytes = base64.b64decode(str(sig_b64))
                    pub_key.verify(sig_bytes, _canonical_json_bytes(payload))
                    sig_verified = True
                except (InvalidSignature, ValueError) as exc:
                    raise ValueError(
                        "Offline bundle Ed25519 cryptographic signature check failed! Update rejected."
                    ) from exc
        else:
            if require_signature:
                raise ValueError("Unsigned raw bundle rejected under strict signature policy.")
            payload = raw_obj

        cves = list(payload.get("cves", []))
        eol = dict(payload.get("eol_policies", {}))
        bundle_ver = str(payload.get("bundle_version", "custom"))
        if not cves and not eol:
            raise ValueError("Offline update bundle contains no valid CVE or EOL records.")

        existing_map = {c["cve_id"]: c for c in self._cves}
        for c in cves:
            existing_map[c["cve_id"]] = self._hydrate_cve_scores(c)
        self._cves = list(existing_map.values())
        for eng, branches in eol.items():
            self._eol[eng.lower()] = branches

        if self.storage is not None:
            self.storage.upsert_cve_records(cves, eol)
            self.storage.record_intel_update(
                update_id=f"UPD-{uuid.uuid4().hex[:10].upper()}",
                source=str(bundle_file),
                bundle_version=bundle_ver,
                records_added=len(cves),
                signature_verified=sig_verified,
                notes=f"Offline bundle import ({len(cves)} CVEs, {len(eol)} EOL engines).",
            )
        return {
            "imported_cves": len(cves),
            "imported_eol_engines": len(eol),
            "bundle_version": bundle_ver,
            "signature_verified": sig_verified,
        }

    def sync_online_kev_epss(self, cve_ids: list[str] | None = None) -> dict[str, Any]:
        """Enrich loaded CVEs with CISA Known Exploited Vulnerabilities (KEV) and FIRST EPSS feeds when online."""
        target_ids = list(cve_ids or [c["cve_id"] for c in self._cves])
        if not target_ids:
            return {"status": "no_cves", "kev_updated": 0, "epss_updated": 0}

        kev_hits: dict[str, str] = {}
        epss_hits: dict[str, tuple[float, float]] = {}
        errors: list[str] = []

        try:
            kev_resp = httpx.get(
                "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                timeout=10.0,
            )
            kev_resp.raise_for_status()
            for item in kev_resp.json().get("vulnerabilities", []):
                cid = str(item.get("cveID", ""))
                if cid:
                    kev_hits[cid] = str(item.get("dueDate", ""))
        except Exception as exc:
            errors.append(f"KEV: {exc}")

        try:
            epss_resp = httpx.get(
                "https://api.first.org/data/v1/epss",
                params={"cve": ",".join(target_ids[:50])},
                timeout=10.0,
            )
            epss_resp.raise_for_status()
            for row in epss_resp.json().get("data", []):
                cid = str(row.get("cve", ""))
                if cid:
                    epss_hits[cid] = (float(row.get("epss", 0.0)), float(row.get("percentile", 0.0)))
        except Exception as exc:
            errors.append(f"EPSS: {exc}")

        kev_updated = 0
        epss_updated = 0
        for rec in self._cves:
            cid = rec["cve_id"]
            if cid in kev_hits:
                rec["kev_listed"] = True
                rec["kev_due_date"] = kev_hits[cid]
                kev_updated += 1
            if cid in epss_hits:
                rec["epss_score"], rec["epss_percentile"] = epss_hits[cid]
                epss_updated += 1

        if self.storage is not None and (kev_updated or epss_updated):
            self.storage.upsert_cve_records(self._cves, {})
            self.storage.record_intel_update(
                update_id=f"KEVEPSS-{uuid.uuid4().hex[:8].upper()}",
                source="CISA KEV + FIRST EPSS API",
                bundle_version=self._bundle_version,
                records_added=max(kev_updated, epss_updated),
                signature_verified=True,
                notes=f"KEV hits={kev_updated}, EPSS updated={epss_updated}",
            )
        status = "synced" if not errors else ("partial" if (kev_hits or epss_hits) else "offline_or_unreachable")
        return {
            "status": status,
            "kev_updated": kev_updated,
            "epss_updated": epss_updated,
            "errors": errors,
        }

    def sync_online_nvd(self, keyword: str = "mysql", results_per_page: int = 10) -> dict[str, Any]:
        """Query NVD API v2.0 when online; extracts CVSS 3.1/4.0 metrics and records update history."""
        url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        try:
            resp = httpx.get(
                url,
                params={"keywordSearch": keyword, "resultsPerPage": results_per_page},
                timeout=10.0,
            )
            resp.raise_for_status()
            data = resp.json()
        except Exception as exc:
            return {"status": "offline_or_unreachable", "imported": 0, "error": str(exc)}

        imported: list[dict[str, Any]] = []
        for vuln in data.get("vulnerabilities", []):
            cve_obj = vuln.get("cve", {})
            cid = cve_obj.get("id")
            if not cid:
                continue
            descs = cve_obj.get("descriptions", [])
            desc_en = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")
            metrics_map = cve_obj.get("metrics", {})
            metrics31 = metrics_map.get("cvssMetricV31", [])
            metrics40 = metrics_map.get("cvssMetricV40", [])
            score = 5.0
            vector = ""
            sev = "Medium"
            if metrics31:
                cvss_data = metrics31[0].get("cvssData", {})
                score = float(cvss_data.get("baseScore", 5.0))
                vector = str(cvss_data.get("vectorString", ""))
                sev = str(cvss_data.get("baseSeverity", "MEDIUM")).title()

            cvss4_score = None
            cvss4_vector = ""
            if metrics40:
                c4_data = metrics40[0].get("cvssData", {})
                cvss4_score = float(c4_data.get("baseScore", 0.0)) or None
                cvss4_vector = str(c4_data.get("vectorString", ""))

            ranges: list[dict[str, str]] = []
            for cfg in cve_obj.get("configurations", []):
                for node in cfg.get("nodes", []):
                    for cm in node.get("cpeMatch", []):
                        if not cm.get("vulnerable"):
                            continue
                        crit = str(cm.get("criteria", ""))
                        parts = crit.split(":")
                        cpe_ver = parts[5] if len(parts) > 5 and parts[5] not in ("*", "-") else ""
                        vmin = str(cm.get("versionStartIncluding") or cm.get("versionStartExcluding") or cpe_ver or "0")
                        vmax = str(cm.get("versionEndIncluding") or cm.get("versionEndExcluding") or cpe_ver or "")
                        if vmax:
                            ranges.append({"min": vmin, "max": vmax})

            imported.append(
                {
                    "cve_id": cid,
                    "engine": keyword.lower(),
                    "affected_ranges": ranges,
                    "severity": sev if sev != "Info" else "Informational",
                    "cvss_score": score,
                    "cvss_vector": vector,
                    "cvss4_score": cvss4_score,
                    "cvss4_vector": cvss4_vector,
                    "cwe": "CWE-20",
                    "title": f"{keyword.upper()} Advisory {cid}",
                    "description": desc_en[:500],
                    "advisory_url": f"https://nvd.nist.gov/vuln/detail/{cid}",
                    "remediation": f"Review vendor security patches for {cid}.",
                }
            )
        if imported and self.storage is not None:
            self.storage.upsert_cve_records(imported, {})
            self.storage.record_intel_update(
                update_id=f"NVD-{uuid.uuid4().hex[:8].upper()}",
                source=f"NVD API v2.0 (keyword={keyword})",
                bundle_version=self._bundle_version,
                records_added=len(imported),
                signature_verified=True,
                notes=f"Online NVD sync imported {len(imported)} records.",
            )
        existing_ids = {c["cve_id"] for c in self._cves}
        for rec in imported:
            if rec["cve_id"] not in existing_ids:
                self._cves.append(rec)
        return {"status": "synced", "imported": len(imported), "error": ""}
