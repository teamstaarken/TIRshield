from __future__ import annotations

"""
TIRad v1.0.0 BloodHound / SharpHound v4 & v5 JSON Importer.

Strictly read-only ingestion from a single JSON file, directory of JSON files,
or ZIP archive (with Zip-Slip path-traversal and size-cap defenses). Converts
SharpHound v4/v5 objects, ACEs, group memberships, trusts, GPOs, and RBCD
metadata into canonical TIRad `ad_data` feeding directly into AD audits,
TIRAD-M19, and tirad.db.
"""

import json
import zipfile
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Tuple

from tirad.core.schema import Confidence, EvidenceState, Finding, FindingStatus, Severity
from tirad.core.vault import redact_obj
from tirad.importers.parsers import MAX_IMPORT_FILE_BYTES, safe_extract_zip_jsons, safe_load_json, safe_read_text

_SH_RIGHT_MAP = {
    "genericall": "GenericAll",
    "writedacl": "WriteDACL",
    "writeowner": "WriteOwner",
    "owns": "Owns",
    "allextendedrights": "AllExtendedRights",
    "genericwrite": "GenericWrite",
    "forcechangepassword": "ForceChangePassword",
    "addmember": "AddMember",
    "addself": "Self-Membership",
    "addkeycredentiallink": "AddKeyCredentialLink",
    "writeallowedtoact": "WriteProperty:msDS-AllowedToActOnBehalfOfOtherIdentity",
    "addallowedtoact": "WriteProperty:msDS-AllowedToActOnBehalfOfOtherIdentity",
    "writeaccountrestrictions": "WriteProperty:msDS-AllowedToActOnBehalfOfOtherIdentity",
    "writespn": "WriteProperty:servicePrincipalName",
    "writegplink": "WriteProperty:gplink",
    "getchanges": "DS-Replication-Get-Changes",
    "getchangesall": "DS-Replication-Get-Changes-All",
}


def _load_payloads(source_path: Path) -> List[Tuple[str, Dict[str, Any]]]:
    p = Path(source_path)
    out: List[Tuple[str, Dict[str, Any]]] = []
    if p.is_file() and p.suffix.lower() == ".zip":
        for name, data in safe_extract_zip_jsons(p, max_file_bytes=MAX_IMPORT_FILE_BYTES):
            if isinstance(data, dict):
                out.append((name, data))
    elif p.is_dir():
        for jf in sorted(p.glob("*.json")):
            data = safe_load_json(safe_read_text(jf, max_bytes=MAX_IMPORT_FILE_BYTES), source_name=jf.name)
            if isinstance(data, dict):
                out.append((jf.name, data))
    elif p.is_file():
        data = safe_load_json(safe_read_text(p, max_bytes=MAX_IMPORT_FILE_BYTES), source_name=p.name)
        if isinstance(data, dict):
            out.append((p.name, data))
    return out


def _obj_name(item: Dict[str, Any]) -> str:
    props = item.get("Properties") or {}
    return str(props.get("samaccountname") or props.get("name") or item.get("ObjectIdentifier") or "unknown").strip()


def _detect_type(fname: str, payload: Dict[str, Any]) -> str:
    meta = payload.get("meta") or {}
    mtype = str(meta.get("type") or "").strip().lower()
    if mtype:
        return mtype
    low = fname.lower()
    for kind in ("users", "groups", "computers", "domains", "gpos", "ous", "containers"):
        if kind in low:
            return kind
    return "unknown"


def _normalize_trust_dir(raw_dir: Any) -> str:
    if isinstance(raw_dir, int):
        return {1: "inbound", 2: "outbound", 3: "bidirectional"}.get(raw_dir, "unknown")
    return str(raw_dir or "unknown").strip().lower()


def import_bloodhound(source_path: Path) -> Tuple[Dict[str, Any], List[Finding]]:
    """
    Parse SharpHound v4/v5 JSON file, directory, or ZIP into canonical `ad_data`.
    """
    p = Path(source_path)
    payloads = _load_payloads(p)

    sid_to_name: Dict[str, str] = {}
    raw_by_type: Dict[str, List[Dict[str, Any]]] = defaultdict(list)

    for fname, payload in payloads:
        kind = _detect_type(fname, payload)
        items = payload.get("data") or []
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            oid = str(item.get("ObjectIdentifier") or "").strip()
            props = item.get("Properties") or {}
            disp = str(props.get("name") or props.get("samaccountname") or oid).strip()
            if oid and disp:
                sid_to_name[oid] = disp
            raw_by_type[kind].append(item)

    domain_name = "unknown.domain"
    dfl = ""
    trusts: List[Dict[str, Any]] = []
    acls: List[Dict[str, Any]] = []
    users: List[Dict[str, Any]] = []
    computers: List[Dict[str, Any]] = []
    group_memberships: Dict[str, List[str]] = defaultdict(list)
    gpos: List[Dict[str, Any]] = []
    privileged_groups: Dict[str, List[str]] = {}

    def _collect_aces(item: Dict[str, Any], target_label: str, *, is_priv: bool = False) -> None:
        for ace in item.get("Aces") or []:
            if not isinstance(ace, dict):
                continue
            raw_right = str(ace.get("RightName") or "").strip().lower()
            mapped = _SH_RIGHT_MAP.get(raw_right)
            if not mapped:
                continue
            p_sid = str(ace.get("PrincipalSID") or "").strip()
            principal = sid_to_name.get(p_sid, p_sid)
            if not principal:
                continue
            ace_dict: Dict[str, Any] = {
                "principal": principal,
                "target_object": target_label,
                "right": mapped,
                "is_inherited": bool(ace.get("IsInherited", False)),
                "target_is_privileged": is_priv or bool((item.get("Properties") or {}).get("highvalue")),
                "access_type": "Allow",
            }
            if ":" in mapped:
                r_part, attr_part = mapped.split(":", 1)
                ace_dict["right"] = r_part
                ace_dict["attribute"] = attr_part
            acls.append(ace_dict)

    for dom in raw_by_type.get("domains", []):
        props = dom.get("Properties") or {}
        if props.get("name"):
            domain_name = str(props["name"]).lower()
        if props.get("functionallevel"):
            dfl = str(props["functionallevel"])
        _collect_aces(dom, f"DC={domain_name.replace('.', ',DC=')}", is_priv=True)
        for tr in dom.get("Trusts") or []:
            if not isinstance(tr, dict):
                continue
            t_name = str(tr.get("TargetDomainName") or tr.get("TargetDomainSid") or "partner.domain").lower()
            trusts.append({
                "partner": t_name,
                "direction": _normalize_trust_dir(tr.get("TrustDirection")),
                "trust_type": str(tr.get("TrustType") or "external").lower(),
                "sid_filtering_enabled": tr.get("SidFilteringEnabled"),
                "selective_auth": tr.get("SelectiveAuthentication"),
                "tgt_delegation_enabled": tr.get("TGTDelegation"),
                "is_transitive": tr.get("IsTransitive"),
            })

    for u in raw_by_type.get("users", []):
        props = u.get("Properties") or {}
        if domain_name == "unknown.domain" and props.get("domain"):
            domain_name = str(props["domain"]).lower()
        uname = _obj_name(u)
        spns = [str(s) for s in (props.get("serviceprincipalnames") or []) if str(s).strip()]
        if props.get("hasspn") and not spns:
            spns = ["<SPN-present>"]
        users.append({
            "sam_account_name": uname,
            "enabled": bool(props.get("enabled", True)),
            "dont_req_preauth": bool(props.get("dontreqpreauth", False)),
            "service_principal_names": spns,
            "admin_count": 1 if props.get("admincount") else 0,
            "password_never_expires": bool(props.get("pwdneverexpires", False)),
            "unconstrained_delegation": bool(props.get("unconstraineddelegation", False)),
            "trusted_to_auth_for_delegation": bool(props.get("trustedtoauth", False)),
            "sid_history": list(props.get("sidhistory") or []),
            "supported_encryption_types": int(props.get("supportedencryptiontypes") or 0),
        })
        _collect_aces(u, uname, is_priv=bool(props.get("admincount")))

    for c in raw_by_type.get("computers", []):
        props = c.get("Properties") or {}
        cname = _obj_name(c)
        rbcd = [
            sid_to_name.get(str(x.get("ObjectIdentifier") or x), str(x.get("ObjectIdentifier") or x))
            for x in (c.get("AllowedToAct") or [])
        ]
        computers.append({
            "name": cname,
            "enabled": bool(props.get("enabled", True)),
            "is_dc": bool(props.get("isdc") or "DOMAIN CONTROLLER" in str(props.get("operatingsystem") or "").upper()),
            "unconstrained_delegation": bool(props.get("unconstraineddelegation", False)),
            "trusted_to_auth_for_delegation": bool(props.get("trustedtoauth", False)),
            "rbcd_principals": rbcd,
        })
        _collect_aces(c, cname, is_priv=bool(props.get("highvalue")))

    for g in raw_by_type.get("groups", []):
        props = g.get("Properties") or {}
        gname = str(props.get("name") or _obj_name(g))
        short = gname.split("@", 1)[0]
        members: List[str] = []
        for m in g.get("Members") or []:
            if isinstance(m, dict):
                m_sid = str(m.get("ObjectIdentifier") or "").strip()
                members.append(sid_to_name.get(m_sid, m_sid))
        if members:
            group_memberships[short].extend(members)
            if short.lower() in ("domain admins", "enterprise admins", "schema admins", "administrators"):
                privileged_groups[short] = members
        _collect_aces(g, gname, is_priv=bool(props.get("highvalue") or short.lower() in ("domain admins", "enterprise admins", "schema admins")))

    for gpo in raw_by_type.get("gpos", []):
        props = gpo.get("Properties") or {}
        gp_name = str(props.get("name") or _obj_name(gpo))
        gp_acls: List[Dict[str, Any]] = []
        for ace in gpo.get("Aces") or []:
            if not isinstance(ace, dict):
                continue
            mapped = _SH_RIGHT_MAP.get(str(ace.get("RightName") or "").lower())
            if mapped:
                p_sid = str(ace.get("PrincipalSID") or "")
                gp_acls.append({
                    "principal": sid_to_name.get(p_sid, p_sid),
                    "right": mapped,
                    "is_non_tier0": True,
                })
        gpos.append({"name": gp_name, "linked_to_tier0": bool(props.get("highvalue")), "acls": gp_acls})

    ad_data = redact_obj({
        "domain": domain_name,
        "domain_functional_level": dfl,
        "users": users,
        "computers": computers,
        "group_memberships": dict(group_memberships),
        "privileged_groups": privileged_groups,
        "acls": acls,
        "trusts": trusts,
        "gpos": gpos,
        "source": "bloodhound_sharphound",
    })

    findings = [Finding(
        finding_id="TIRAD-IMP-BH",
        module="TIRAD-IMPORT",
        title="BloodHound / SharpHound v4/v5 Dataset Imported",
        asset=p.name,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        status=FindingStatus.OBSERVATION,
        evidence_state=EvidenceState.OBSERVED,
        zone="tier0",
        summary=(
            f"Imported SharpHound dataset '{p.name}': {len(users)} user(s), {len(computers)} computer(s), "
            f"{len(group_memberships)} group(s), {len(acls)} ACE(s), {len(trusts)} trust(s), {len(gpos)} GPO(s)."
        ),
        evidence={
            "source": p.name,
            "domain": domain_name,
            "users_count": len(users),
            "computers_count": len(computers),
            "groups_count": len(group_memberships),
            "aces_count": len(acls),
            "trusts_count": len(trusts),
            "gpos_count": len(gpos),
            "detection_method": "bloodhound_sharphound_import",
        },
        remediation="Use imported BloodHound graph metadata to prioritize Tier-0 remediation paths.",
    )]
    return ad_data, findings
