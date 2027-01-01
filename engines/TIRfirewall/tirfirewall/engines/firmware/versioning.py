"""Vendor-specific, branch-aware firmware version parsing & lifecycle evaluation (Module M12).

Generic numeric version comparison breaks across vendor release trains:
- FortiOS: `7.0.15` vs `7.2.8` vs `7.4.4` (different maintenance branches!)
- PAN-OS: `10.2.9-h1` (hotfix suffixes)
- Cisco ASA: `9.16(4)57` (interim patch numbers)
- Check Point: `R81.20` + Jumbo Hotfix Take `68`
- Juniper Junos: `21.4R3-S5.4` (release/service/patch)
- pfSense Plus `24.03` vs CE `2.7.2`
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from tirfirewall.core.finding import FirmwareAssessment
from tirfirewall.core.models import NormalizedFirewallConfig


@dataclass(frozen=True)
class ParsedVersion:
    vendor: str
    raw: str
    branch: str
    comparable_tuple: tuple[int, ...]
    hotfix: int = 0
    valid: bool = True


def parse_vendor_version(vendor: str, version_str: str | None, hotfix_or_take: str | None = None) -> ParsedVersion | None:
    if not version_str:
        return None
    v = version_str.strip()
    vl = vendor.lower()

    # Check Point: R81.20 (+ Take 68) or R81.20.0.63 encoded form
    if "check point" in vl or v.upper().startswith("R"):
        m = re.match(r"R?(\d+)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?", v, re.I)
        if m:
            maj, mino = int(m.group(1)), int(m.group(2))
            patch = int(m.group(3) or 0)
            take = int(m.group(4) or 0)
            if hotfix_or_take:
                mt = re.search(r"(\d+)", str(hotfix_or_take))
                if mt:
                    take = int(mt.group(1))
            return ParsedVersion(vendor, v, f"R{maj}.{mino}", (maj, mino, patch, take), hotfix=take)

    # Cisco ASA: 9.16(4)57
    if "cisco" in vl and "(" in v:
        m = re.match(r"(\d+)\.(\d+)\((\d+)\)(\d+)?", v)
        if m:
            maj, mino, maint = int(m.group(1)), int(m.group(2)), int(m.group(3))
            interim = int(m.group(4) or 0)
            return ParsedVersion(vendor, v, f"{maj}.{mino}", (maj, mino, maint, interim), hotfix=interim)

    # Palo Alto: 10.2.9-h1
    if "palo alto" in vl or "-h" in v.lower():
        m = re.match(r"(\d+)\.(\d+)\.(\d+)(?:-h(\d+))?", v, re.I)
        if m:
            maj, mino, maint = int(m.group(1)), int(m.group(2)), int(m.group(3))
            hf = int(m.group(4) or 0)
            return ParsedVersion(vendor, v, f"{maj}.{mino}", (maj, mino, maint, hf), hotfix=hf)

    # Juniper Junos: 21.4R3-S5.4
    if "juniper" in vl or re.search(r"\d+\.\d+R\d+", v, re.I):
        m = re.match(r"(\d+)\.(\d+)R(\d+)(?:-S(\d+)(?:\.(\d+))?)?", v, re.I)
        if m:
            maj, mino, rel = int(m.group(1)), int(m.group(2)), int(m.group(3))
            svc = int(m.group(4) or 0)
            pt = int(m.group(5) or 0)
            return ParsedVersion(vendor, v, f"{maj}.{mino}R{rel}", (maj, mino, rel, svc, pt), hotfix=svc)

    # Standard dotted version (FortiOS, MikroTik, Sophos, pfSense, OPNsense, F5 TMOS)
    m = re.match(r"v?(\d+)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?", v, re.I)
    if m:
        parts = tuple(int(x) for x in m.groups() if x is not None)
        branch = f"{parts[0]}.{parts[1]}"
        return ParsedVersion(vendor, v, branch, parts + (0,) * max(0, 4 - len(parts)))

    return ParsedVersion(vendor, v, "unknown", (), valid=False)


def version_in_range(
    installed: ParsedVersion,
    branch_spec: str,
    min_incl: str | None,
    max_excl: str | None,
) -> bool | None:
    """Branch-aware range check.

    Returns:
        True  - definitively inside affected range
        False - definitively outside affected range
        None  - insufficient information to determine
    """
    if not installed.valid:
        return None
    if branch_spec != "*" and installed.branch != branch_spec:
        return False
    if min_incl:
        pmin = parse_vendor_version(installed.vendor, min_incl)
        if pmin is None or not pmin.valid:
            return None
        if installed.comparable_tuple < pmin.comparable_tuple:
            return False
    if max_excl:
        pmax = parse_vendor_version(installed.vendor, max_excl)
        if pmax is None or not pmax.valid:
            return None
        if installed.comparable_tuple >= pmax.comparable_tuple:
            return False
    return True


def assess_firmware(
    norm: NormalizedFirewallConfig,
    lifecycle_records: list[dict] | None = None,
) -> FirmwareAssessment:
    """Build vendor-aware firmware lifecycle assessment."""
    a = norm.asset
    pv = parse_vendor_version(a.vendor, a.firmware_version, a.hotfix_or_take)
    fa = FirmwareAssessment(
        asset_id=a.asset_id,
        vendor=a.vendor,
        platform=a.platform,
        installed_version=a.firmware_version,
        parsed_branch=pv.branch if pv else None,
        build_number=a.build_number,
        hotfix_or_take=a.hotfix_or_take,
        lifecycle_status="unknown",
        advisory_notes=[],
    )
    if not pv or not pv.valid:
        fa.advisory_notes.append("Firmware version unavailable or unparsed; verify manually against vendor lifecycle notice.")
        return fa

    for rec in lifecycle_records or []:
        if rec["vendor"].lower() in a.vendor.lower() and rec["branch"] == pv.branch:
            fa.recommended_release = rec.get("recommended_release")
            fa.eos_date = rec.get("eos_date")
            fa.eol_date = rec.get("eol_date")
            fa.end_of_support = bool(rec.get("is_eos", False))
            fa.lifecycle_status = rec.get("lifecycle_status", "maintenance")
            fa.source = rec.get("source", "local_intel_db")
            if rec.get("note"):
                fa.advisory_notes.append(rec["note"])
            rec_pv = parse_vendor_version(a.vendor, rec.get("recommended_release"))
            if rec_pv and rec_pv.valid and pv.comparable_tuple < rec_pv.comparable_tuple:
                fa.advisory_notes.append(
                    f"Installed release {a.firmware_version} lags recommended branch maintenance release {rec['recommended_release']}."
                )
            return fa

    fa.advisory_notes.append(
        f"No local lifecycle record matched {a.vendor} branch '{pv.branch}'. Refresh intelligence DB or verify vendor EoS/EoL portal."
    )
    return fa
