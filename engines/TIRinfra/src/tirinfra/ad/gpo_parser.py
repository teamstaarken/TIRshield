"""Offline Windows GPO parsers: secedit .inf, gpresult /x XML (XXE-safe), and JSON baseline."""

from __future__ import annotations

import configparser
import json
from pathlib import Path
from typing import Any

from tirinfra.core.security import parse_xml_safely


def parse_secedit_inf(path: Path) -> dict[str, dict[str, str]]:
    """Parse UTF-16/UTF-8 Windows secedit export (.inf) into lower-cased section/key maps."""
    raw = path.read_bytes()
    text = (
        raw.decode("utf-16", errors="ignore")
        if raw.startswith((b"\xff\xfe", b"\xfe\xff"))
        else raw.decode("utf-8", errors="ignore")
    )
    cp = configparser.ConfigParser(interpolation=None, strict=False)
    cp.optionxform = str  # type: ignore[assignment]
    cp.read_string(text)
    return {
        sec.lower(): {k.strip().lower(): v.strip() for k, v in cp.items(sec)}
        for sec in cp.sections()
    }


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[-1] if "}" in tag else tag


def parse_gpresult_xml(path: Path) -> dict[str, Any]:
    """Parse Windows `gpresult /x` XML safely using defusedxml (blocks XXE)."""
    root = parse_xml_safely(path)
    out: dict[str, Any] = {
        "system access": {},
        "registry values": {},
        "privilege rights": {},
        "firewall_inbound_default": {},
    }
    for elem in root.iter():
        tname = _strip_ns(elem.tag).lower()
        if tname == "account":
            name = ""
            num: str | None = None
            for child in elem:
                ct = _strip_ns(child.tag).lower()
                if ct == "name" and child.text:
                    name = child.text.strip().lower()
                elif ct == "settingnumber" and child.text:
                    num = child.text.strip()
            if name and num is not None:
                out["system access"][name] = num
        elif tname == "securityoptions":
            key_n = ""
            val = ""
            for child in elem:
                ct = _strip_ns(child.tag).lower()
                if ct == "keyname" and child.text:
                    key_n = child.text.strip().lower()
                elif ct in {"settingnumber", "settingstring"} and child.text:
                    val = child.text.strip()
            if key_n and val != "":
                out["registry values"][key_n] = val
        elif tname == "userrightsassignment":
            right = ""
            members: list[str] = []
            for child in elem:
                ct = _strip_ns(child.tag).lower()
                if ct == "name" and child.text:
                    right = child.text.strip().lower()
                elif ct == "member":
                    for m_ch in child:
                        if _strip_ns(m_ch.tag).lower() == "name" and m_ch.text:
                            members.append(m_ch.text.strip())
            if right and members:
                out["privilege rights"][right] = ", ".join(members)
        elif tname in {"domainprofile", "privateprofile", "publicprofile"}:
            prof_name = tname.replace("profile", "").capitalize()
            for child in elem:
                ct = _strip_ns(child.tag).lower()
                if ct == "defaultinboundaction" and child.text:
                    out["firewall_inbound_default"][prof_name] = child.text.strip()
    return out


def parse_gpo_file(path: Path) -> dict[str, Any]:
    """Auto-dispatch .inf (secedit), .xml (gpresult /x), or .json GPO baseline files."""
    ext = path.suffix.lower()
    if ext == ".inf":
        return parse_secedit_inf(path)
    if ext == ".xml":
        return parse_gpresult_xml(path)
    if ext == ".json":
        obj = json.loads(path.read_text(encoding="utf-8"))
        return obj if isinstance(obj, dict) else {}
    raise ValueError(f"Unsupported GPO baseline format '{ext}' (expected .inf, .xml, or .json).")
