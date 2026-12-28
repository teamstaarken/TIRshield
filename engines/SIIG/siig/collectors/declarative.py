"""Shared declarative HTTP signature evaluation engine for SIIG Stage 1 collectors."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import httpx
import yaml

DATA_DIR: Path = Path(__file__).resolve().parent.parent / "data"

_CAPTCHA_MARKERS = (
    "cf-turnstile",
    "g-recaptcha",
    "hcaptcha",
    "verify you are human",
    "just a moment...",
    "attention required! | cloudflare",
)


def load_declarative_registry(path: Path) -> dict[str, Any]:
    """Load an internal or custom JSON/YAML probe signature definition file."""
    text = path.read_text(encoding="utf-8")
    suffix = path.suffix.lower()
    if suffix in {".yaml", ".yml"}:
        loaded = yaml.safe_load(text)
    else:
        loaded = json.loads(text)
    if not isinstance(loaded, dict):
        raise ValueError(f"Registry file {path} must decode to a JSON/YAML object.")
    return loaded


def get_json_path(data: Any, path: list[str | int]) -> Any:
    """Safely navigate nested dicts/lists via key/index steps."""
    cur = data
    for step in path:
        if isinstance(step, int):
            if not isinstance(cur, list) or not (0 <= step < len(cur)):
                return None
            cur = cur[step]
        elif isinstance(cur, dict):
            if step not in cur:
                return None
            cur = cur[step]
        else:
            return None
    return cur


def format_template_obj(obj: Any, variables: dict[str, str]) -> Any:
    """Recursively substitute `{key}` placeholders across strings, lists, and dicts."""
    if isinstance(obj, str):
        return obj.format(**variables)
    if isinstance(obj, list):
        return [format_template_obj(item, variables) for item in obj]
    if isinstance(obj, dict):
        return {k: format_template_obj(v, variables) for k, v in obj.items()}
    return obj


def _is_captcha_or_waf(text: str) -> bool:
    sample = text[:8000].lower()
    return any(marker in sample for marker in _CAPTCHA_MARKERS)


async def execute_declarative_probe(
    client: httpx.AsyncClient,
    spec: dict[str, Any],
    variables: dict[str, str],
    *,
    timeout: float,
    url_override: str | None = None,
    extra_headers: dict[str, str] | None = None,
) -> tuple[bool | None, str | None, dict[str, Any], str | None]:
    """Execute one declarative probe and return (exists, profile_url, metadata, error)."""
    # Strict safety guard: never send OTPs, alerts, or password-reset emails to target.
    if spec.get("notifies_target") is True or spec.get("triggers_otp") is True:
        return None, None, {}, "skipped_intrusive_probe"

    url = url_override or str(spec.get("url_template") or spec.get("api_template") or "").format(**variables)
    fallback_profile = (
        str(spec["profile_url_template"]).format(**variables)
        if spec.get("profile_url_template")
        else (
            str(spec["profile_template"]).format(**variables)
            if spec.get("profile_template")
            else url
        )
    )
    method = str(spec.get("method") or "GET").upper()
    headers = dict(spec.get("headers") or {})
    if extra_headers:
        headers.update(extra_headers)

    json_body = (
        format_template_obj(spec["json_body_template"], variables)
        if "json_body_template" in spec and spec["json_body_template"] is not None
        else None
    )
    form_body = (
        format_template_obj(spec["form_body_template"], variables)
        if "form_body_template" in spec and spec["form_body_template"] is not None
        else None
    )

    try:
        response = await client.request(
            method,
            url,
            headers=headers or None,
            json=json_body,
            data=form_body,
            timeout=timeout,
            follow_redirects=True,
        )
    except httpx.TimeoutException:
        return None, fallback_profile, {}, f"timeout ({timeout:.1f}s)"
    except httpx.RequestError as exc:
        return None, fallback_profile, {}, f"network_error ({exc.__class__.__name__})"

    not_found_statuses = set(spec.get("not_found_statuses") or [404])
    rate_limit_statuses = set(spec.get("rate_limit_statuses") or [429])
    blocked_statuses = set(spec.get("blocked_statuses") or [])
    found_statuses = set(spec.get("found_statuses") or [200])

    if response.status_code in not_found_statuses:
        return False, fallback_profile, {}, None
    if response.status_code in rate_limit_statuses:
        return None, fallback_profile, {}, "rate_limited"
    if response.status_code in blocked_statuses:
        return None, fallback_profile, {}, f"blocked_{response.status_code}"
    if response.status_code not in found_statuses:
        return None, fallback_profile, {}, f"http_{response.status_code}"

    if _is_captcha_or_waf(response.text):
        return None, fallback_profile, {}, "captcha_or_waf_gate"

    mode = str(spec.get("response_mode") or "").lower()
    if not mode:
        ctype = (response.headers.get("content-type") or "").lower()
        mode = (
            "json"
            if ("json" in ctype or "json_truthy_path" in spec or "json_equals" in spec)
            else "text"
        )

    extracted_meta: dict[str, Any] = {}
    resolved_profile = fallback_profile

    if mode == "json":
        try:
            payload = response.json()
        except ValueError:
            return None, fallback_profile, {}, "invalid_json"

        # Check suspension/exclusion regex or json_equals
        if "json_equals" in spec and isinstance(spec["json_equals"], dict):
            eq_spec = spec["json_equals"]
            val = get_json_path(payload, eq_spec.get("path") or [])
            if val != eq_spec.get("value"):
                return False, fallback_profile, {}, None

        if "json_truthy_path" in spec:
            truthy = get_json_path(payload, spec["json_truthy_path"])
            if not truthy:
                return False, fallback_profile, {}, None

        if spec.get("profile_url_path"):
            p_val = get_json_path(payload, spec["profile_url_path"])
            if isinstance(p_val, str) and p_val.strip():
                resolved_profile = p_val.strip()

        for out_key, path in (spec.get("extract_paths") or {}).items():
            val = get_json_path(payload, path)
            if val not in (None, "", [], {}):
                extracted_meta[out_key] = val
        return True, resolved_profile, extracted_meta, None

    # Text / HTML / RSS regex matching
    body_slice = response.text[:350000]
    not_found_rx = spec.get("not_found_regex")
    if not_found_rx and re.search(str(not_found_rx), body_slice, re.IGNORECASE):
        return False, fallback_profile, {}, None

    body_rx = spec.get("body_regex")
    if body_rx:
        match = re.search(str(body_rx), body_slice, re.IGNORECASE)
        if not match:
            return False, fallback_profile, {}, None
        if match.groups():
            extracted_meta["matched_label"] = match.group(1).strip()

    return True, resolved_profile, extracted_meta, None
