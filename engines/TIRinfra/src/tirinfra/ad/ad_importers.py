"""Offline redacted parsers for NetExec/CrackMapExec, Responder, and BloodHound JSON."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

_GENERIC_ACCT_HINTS = {
    "admin", "itadmin", "helpdesk", "reception", "scan", "auditor", "user", "test", "guest", "tally", "backup",
}
_NTLMV2_HASH_RE = re.compile(r"[^\s:]+::[^\s:]*:[0-9a-fA-F]{16}:[0-9a-fA-F]{32}:[0-9a-fA-F]+")
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_BADPWD_RE = re.compile(r"([a-zA-Z0-9._\-]+)\s+badpwdcount[:=]\s*([1-9]\d*)", re.IGNORECASE)


def parse_netexec_log(path: Path) -> dict[str, Any]:
    """Parse NetExec/CrackMapExec text output safely (no raw hashes or passwords retained)."""
    raw = path.read_text(encoding="utf-8", errors="ignore")
    unsigned_hosts: set[str] = set()
    pwned_hosts: set[str] = set()
    generic_accounts: set[str] = set()
    badpwd_accounts: set[str] = set()
    workgroup_hosts: set[str] = set()

    for line in raw.splitlines():
        low = line.lower()
        ips = _IP_RE.findall(line)
        if "signing:false" in low or "signing: false" in low:
            unsigned_hosts.update(ips)
        if "pwn3d!" in low:
            pwned_hosts.update(ips)
        if "workgroup" in low or "status_logon_failure" in low:
            workgroup_hosts.update(ips)
        for m in _BADPWD_RE.finditer(line):
            badpwd_accounts.add(f"{m.group(1)} (badpwdcount={m.group(2)})")
        # Extract generic/shared usernames without echoing secrets
        if "user:" in low or "\\" in line:
            for hint in _GENERIC_ACCT_HINTS:
                if re.search(rf"\b{re.escape(hint)}[._\d]*\b", low) and "password" not in low:
                    generic_accounts.add(hint)

    return {
        "source": path.name,
        "smb_signing_disabled_hosts": sorted(unsigned_hosts),
        "pwned_hosts": sorted(pwned_hosts),
        "workgroup_hosts": sorted(workgroup_hosts),
        "generic_accounts": sorted(generic_accounts),
        "badpwd_accounts": sorted(badpwd_accounts)[:25],
    }


def parse_responder_log(path: Path) -> dict[str, Any]:
    """Detect LLMNR/NBT-NS/mDNS hash-capture exposure from Responder logs with strict hash redaction."""
    raw = path.read_text(encoding="utf-8", errors="ignore")
    protocols: set[str] = set()
    victims: set[str] = set()
    hash_count = 0
    for line in raw.splitlines():
        low = line.lower()
        if "llmnr" in low:
            protocols.add("LLMNR")
        if "nbt-ns" in low or "nbns" in low:
            protocols.add("NBT-NS")
        if "mdns" in low:
            protocols.add("mDNS")
        if _NTLMV2_HASH_RE.search(line) or "ntlmv2" in low or "ntlmssp" in low:
            hash_count += 1
            victims.update(_IP_RE.findall(line))
    return {
        "source": path.name,
        "protocols_poisoned": sorted(protocols),
        "ntlm_events_count": hash_count,
        "affected_hosts": sorted(victims),
    }


def parse_bloodhound_json(path: Path) -> dict[str, Any]:
    """Parse BloodHound CE / legacy users/computers JSON exports for high-risk AD posture counts."""
    obj = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    rows = obj.get("data") if isinstance(obj, dict) else (obj if isinstance(obj, list) else [])
    if not isinstance(rows, list):
        return {"source": path.name, "kerberoastable": [], "asrep_roastable": [], "unconstrained_delegation": [], "enabled_admins": 0}
    kerberoast: list[str] = []
    asrep: list[str] = []
    unconstrained: list[str] = []
    enabled_admins = 0
    for item in rows:
        if not isinstance(item, dict):
            continue
        props = item.get("Properties") if isinstance(item.get("Properties"), dict) else item
        name = str(props.get("name") or props.get("samaccountname") or "unknown")
        if props.get("hasspn") is True and props.get("enabled", True) is not False:
            kerberoast.append(name)
        if props.get("dontreqpreauth") is True and props.get("enabled", True) is not False:
            asrep.append(name)
        if props.get("unconstraineddelegation") is True:
            unconstrained.append(name)
        if props.get("admincount") is True and props.get("enabled", True) is not False:
            enabled_admins += 1
    return {
        "source": path.name,
        "kerberoastable": sorted(kerberoast)[:50],
        "asrep_roastable": sorted(asrep)[:50],
        "unconstrained_delegation": sorted(unconstrained)[:50],
        "enabled_admins": enabled_admins,
    }
