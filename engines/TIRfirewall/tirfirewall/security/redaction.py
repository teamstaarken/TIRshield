"""Multi-vendor secret redaction engine with pre-redaction metadata extraction.

Secrets (PSKs, passwords, API tokens, private keys, SNMP communities) are analyzed
strictly in-memory for non-reversible quality/scheme indicators and IMMEDIATELY
replaced with deterministic `[REDACTED:<category>]` placeholders.
"""

from __future__ import annotations

import hashlib
import math
import re
import secrets
from collections import Counter
from dataclasses import dataclass, field

from tirfirewall.core.models import SecretIndicator

REDACTED_TAG = "[REDACTED:{category}]"
# Ephemeral per-run salt so reuse digests detect duplicate secrets within a config WITHOUT creating rainbow-table hashes!
_RUN_REUSE_SALT = secrets.token_bytes(16)
_DEFAULT_SECRETS: frozenset[str] = frozenset({
    "public", "private", "admin", "password", "cisco", "fortinet", "123456",
    "default", "changeme", "root", "pass", "secret", "firewall", "paloalto",
})


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def classify_secret_indicator(
    raw_value: str,
    field_name: str,
    context: str = "",
) -> SecretIndicator:
    """Compute non-reversible strength/scheme metadata strictly before redaction."""
    val = raw_value.strip().strip('"').strip("'")
    if not val or val.startswith("[REDACTED:"):
        return SecretIndicator(
            field_name=field_name,
            context=context,
            present=bool(val),
            length_bucket="unknown",
            entropy_class="unknown",
        )

    is_hashed = False
    scheme = "plaintext"
    weak = True

    if val.startswith("ENC "):
        is_hashed, scheme, weak = True, "vendor_enc", False
    elif val.startswith(("$2a$", "$2b$", "$2y$")):
        is_hashed, scheme, weak = True, "bcrypt", False
    elif val.startswith("$argon2"):
        is_hashed, scheme, weak = True, "argon2", False
    elif val.startswith("$6$"):
        is_hashed, scheme, weak = True, "sha512crypt", False
    elif val.startswith("$5$"):
        is_hashed, scheme, weak = True, "sha256crypt", False
    elif val.startswith(("$1$", "$apr1$")):
        is_hashed, scheme, weak = True, "md5crypt", True
    elif val.startswith(("$8$", "$9$")):
        is_hashed, scheme, weak = True, "pbkdf2_scrypt", False
    elif val.startswith("$9$"):
        is_hashed, scheme, weak = True, "junos_type9_reversible", True
    elif val.startswith(("$AQ.", "-HASH-", "PBKDF2")):
        is_hashed, scheme, weak = True, "pbkdf2_sha", False
    elif field_name.lower() in ("cisco_type7", "type7"):
        is_hashed, scheme, weak = True, "cisco_type7", True
    elif field_name.lower() == "cisco_type5":
        is_hashed, scheme, weak = True, "md5crypt", True
    elif re.fullmatch(r"[0-9a-fA-F]{32}", val) and "hash" in field_name.lower():
        is_hashed, scheme, weak = True, "md5", True
    elif val.startswith("-----BEGIN"):
        is_hashed, scheme, weak = False, "private_key_pem", False

    # Length bucket (never store exact length to avoid leaking information)
    n = len(val)
    if n == 0:
        bucket = "empty"
    elif n < 8:
        bucket = "short(<8)"
    elif n < 12:
        bucket = "medium(8-11)"
    elif n < 20:
        bucket = "strong(12-19)"
    else:
        bucket = "very_strong(20+)"

    ent = _shannon_entropy(val)
    is_default = val.lower() in _DEFAULT_SECRETS
    if not is_hashed:
        if is_default:
            ent_class = "low"
            weak = True
        elif ent < 2.8 or n < 10:
            ent_class = "low"
            weak = True
        elif ent < 3.6:
            ent_class = "medium"
            weak = False if n >= 12 else True
        else:
            ent_class = "high"
            weak = False if n >= 12 else True
    else:
        ent_class = "hashed"

    reuse_digest = hashlib.sha256(_RUN_REUSE_SALT + val.encode("utf-8", errors="ignore")).hexdigest()[:16]

    return SecretIndicator(
        field_name=field_name,
        context=context,
        present=True,
        is_encrypted_or_hashed=is_hashed,
        hash_scheme=scheme,
        is_weak_scheme=weak,
        is_default_credential=is_default,
        reuse_digest=reuse_digest,
        length_bucket=bucket,
        entropy_class=ent_class,
    )


@dataclass
class RedactionResult:
    """Output of secret redaction over a configuration or log text."""

    redacted_text: str
    total_redacted: int = 0
    categories: dict[str, int] = field(default_factory=dict)
    indicators: list[SecretIndicator] = field(default_factory=list)


# Ordered regex patterns covering PEM keys, vendor CLI/XML/JSON secrets, tokens, SNMP strings.
# Linear-time patterns carefully written to prevent catastrophic backtracking (ReDoS).
_PEM_PATTERN = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |ENCRYPTED |OPENSSH )?PRIVATE KEY-----"
    r"[\s\S]*?"
    r"-----END (?:RSA |EC |DSA |ENCRYPTED |OPENSSH )?PRIVATE KEY-----",
    re.MULTILINE,
)

# FortiGate / Junos / generic `set <key> <value>`
_SET_SECRET_PATTERN = re.compile(
    r"(?im)^(\s*set\s+(?:password|passwd|psksecret|secret|private-key|api-key|auth-pwd|priv-pwd|"
    r"key-chain|ldap-bind-password|bind-password|shared-secret|encrypted-password|community|"
    r"pre-shared-key|client-secret|access-token|token)\s+)(.+?)\s*$"
)

# Cisco ASA / IOS / RouterOS secrets
_CISCO_ENABLE_SECRET = re.compile(
    r"(?im)^(\s*enable\s+(?:secret|password)(?:\s+\d+)?\s+)(\S+)(.*)$"
)
_CISCO_USER_SECRET = re.compile(
    r"(?im)^(\s*username\s+\S+.*?\s+(?:password|secret)(?:\s+(?P<lvl>0|5|7|8|9))?\s+)(\S+)(.*)$"
)
_CISCO_SNMP = re.compile(
    r"(?im)^(\s*snmp-server\s+community\s+)(\S+)(.*)$"
)
_CISCO_SNMP_HOST = re.compile(
    r"(?im)^(\s*snmp-server\s+host\s+\S+\s+\S+\s+community\s+)(\S+)(.*)$"
)
_CISCO_PSK = re.compile(
    r"(?im)^(\s*(?:pre-shared-key|ikev[12]\s+(?:local|remote)-authentication\s+pre-shared-key)\s+(?:key\s+)?)(\S+)(.*)$"
)
_CISCO_CRYPTO_KEY = re.compile(
    r"(?im)^(\s*(?:crypto|tacacs|radius|ldap)\b[^\n]{0,80}\bkey\s+(?:\d+\s+)?)(\S+)(.*)$"
)

# XML tag secrets (Palo Alto, Sophos, pfSense, OPNsense)
_XML_SECRET_PATTERN = re.compile(
    r"(?is)(<(?:password|phash|psk|pre-shared-key|shared-secret|private-key|prv|key|bind-password|"
    r"api-key|secret|auth-password|priv-password|community|bcrypt-hash|md5-hash|sha512-hash|"
    r"client-secret|presharedkey|passphrase)[^>]*>)([^<]+)(</[^>]+>)"
)

# JSON / YAML key-value secrets (Check Point, Cloud configs, MikroTik attributes)
_JSON_SECRET_PATTERN = re.compile(
    r'(?im)("?(?:password|passwd|psk|psksecret|pre_shared_key|pre-shared-key|shared_secret|'
    r'shared-secret|api_key|api-key|apikey|access_token|secret_key|client_secret|'
    r'private_key|private-key|auth_password|priv_password|community|secret|token|'
    r'wpa-passphrase|passphrase|snmp_community)"?\s*[:=]\s*)(?:"([^"\n]*)"|\'([^\'\n]*)\'|([^\s,}\]\n]+))'
)

# Cloud / SaaS tokens
_AWS_KEY_PATTERN = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_BEARER_PATTERN = re.compile(r"(?i)(Bearer\s+)([A-Za-z0-9\-._~+/]+=*)")
_MIKROTIK_SECRET_PATTERN = re.compile(
    r"(?im)(\b(?:secret|password|auth-password|enc-password|passphrase)=)(?:\"([^\"]*)\"|([^\s]+))"
)


def _bump(categories: dict[str, int], cat: str) -> None:
    categories[cat] = categories.get(cat, 0) + 1


def redact_secrets(text: str, extract_indicators: bool = True) -> RedactionResult:
    """Redact credentials, keys, tokens, PSKs, and SNMP communities from arbitrary text."""
    categories: dict[str, int] = {}
    indicators: list[SecretIndicator] = []
    out = text

    def _replace_pem(m: re.Match[str]) -> str:
        _bump(categories, "private_key")
        if extract_indicators:
            indicators.append(classify_secret_indicator(m.group(0), "private_key", "pem_block"))
        return REDACTED_TAG.format(category="PRIVATE_KEY")

    out = _PEM_PATTERN.sub(_replace_pem, out)

    def _replace_set(m: re.Match[str]) -> str:
        prefix, val = m.group(1), m.group(2)
        if val.strip().startswith("[REDACTED:"):
            return m.group(0)
        cat = "psk" if "psk" in prefix.lower() or "pre-shared" in prefix.lower() else (
            "snmp_community" if "community" in prefix.lower() else (
                "api_token" if "api-key" in prefix.lower() or "token" in prefix.lower() else "password"
            )
        )
        _bump(categories, cat)
        if extract_indicators:
            indicators.append(classify_secret_indicator(val, cat, prefix.strip()[:48]))
        return f"{prefix}{REDACTED_TAG.format(category=cat.upper())}"

    out = _SET_SECRET_PATTERN.sub(_replace_set, out)

    def _replace_cisco_enable(m: re.Match[str]) -> str:
        prefix, val, suffix = m.group(1), m.group(2), m.group(3)
        if val.startswith("[REDACTED:"):
            return m.group(0)
        _bump(categories, "password")
        if extract_indicators:
            indicators.append(classify_secret_indicator(val, "enable_secret", prefix.strip()[:48]))
        return f"{prefix}{REDACTED_TAG.format(category='PASSWORD')}{suffix}"

    out = _CISCO_ENABLE_SECRET.sub(_replace_cisco_enable, out)

    def _replace_cisco_user(m: re.Match[str]) -> str:
        prefix, lvl, val, suffix = m.group(1), m.group("lvl"), m.group(3), m.group(4)
        if val.startswith("[REDACTED:"):
            return m.group(0)
        _bump(categories, "password")
        if extract_indicators:
            field_name = f"cisco_type{lvl}" if lvl in ("5", "7") else "username_password"
            indicators.append(classify_secret_indicator(val, field_name, prefix.strip()[:48]))
        return f"{prefix}{REDACTED_TAG.format(category='PASSWORD')}{suffix}"

    out = _CISCO_USER_SECRET.sub(_replace_cisco_user, out)

    def _replace_cisco_snmp(m: re.Match[str]) -> str:
        prefix, val, suffix = m.group(1), m.group(2), m.group(3)
        if val.startswith("[REDACTED:"):
            return m.group(0)
        _bump(categories, "snmp_community")
        if extract_indicators:
            indicators.append(classify_secret_indicator(val, "snmp_community", prefix.strip()[:48]))
        return f"{prefix}{REDACTED_TAG.format(category='SNMP_COMMUNITY')}{suffix}"

    out = _CISCO_SNMP.sub(_replace_cisco_snmp, out)
    out = _CISCO_SNMP_HOST.sub(_replace_cisco_snmp, out)

    def _replace_cisco_psk(m: re.Match[str]) -> str:
        prefix, val, suffix = m.group(1), m.group(2), m.group(3)
        if val.startswith("[REDACTED:"):
            return m.group(0)
        _bump(categories, "psk")
        if extract_indicators:
            indicators.append(classify_secret_indicator(val, "psk", prefix.strip()[:48]))
        return f"{prefix}{REDACTED_TAG.format(category='PSK')}{suffix}"

    out = _CISCO_PSK.sub(_replace_cisco_psk, out)
    out = _CISCO_CRYPTO_KEY.sub(_replace_cisco_psk, out)

    def _replace_xml(m: re.Match[str]) -> str:
        open_tag, val, close_tag = m.group(1), m.group(2), m.group(3)
        stripped = val.strip()
        if not stripped or stripped.startswith("[REDACTED:"):
            return m.group(0)
        tl = open_tag.lower()
        cat = "psk" if ("psk" in tl or "preshared" in tl or "shared-secret" in tl) else (
            "private_key" if ("prv" in tl or "private-key" in tl) else (
                "snmp_community" if "community" in tl else (
                    "api_token" if "api-key" in tl else "password"
                )
            )
        )
        _bump(categories, cat)
        if extract_indicators:
            indicators.append(classify_secret_indicator(stripped, cat, open_tag[:40]))
        return f"{open_tag}{REDACTED_TAG.format(category=cat.upper())}{close_tag}"

    out = _XML_SECRET_PATTERN.sub(_replace_xml, out)

    def _replace_mikrotik(m: re.Match[str]) -> str:
        prefix = m.group(1)
        val = m.group(2) if m.group(2) is not None else (m.group(3) or "")
        if val.startswith("[REDACTED:"):
            return m.group(0)
        cat = "psk" if "secret" in prefix.lower() or "passphrase" in prefix.lower() else "password"
        _bump(categories, cat)
        if extract_indicators:
            indicators.append(classify_secret_indicator(val, cat, prefix[:32]))
        return f'{prefix}"{REDACTED_TAG.format(category=cat.upper())}"'

    out = _MIKROTIK_SECRET_PATTERN.sub(_replace_mikrotik, out)

    def _replace_json(m: re.Match[str]) -> str:
        prefix = m.group(1)
        val = m.group(2) if m.group(2) is not None else (
            m.group(3) if m.group(3) is not None else (m.group(4) or "")
        )
        if not val or val.startswith("[REDACTED:") or val.lower() in ("true", "false", "null", "none", "[]", "{}"):
            return m.group(0)
        pl = prefix.lower()
        if "key" in pl and "psk" not in pl and "pass" not in pl and "api" not in pl and "secret" not in pl:
            return m.group(0)
        cat = "psk" if ("psk" in pl or "shared" in pl or "passphrase" in pl) else (
            "api_token" if ("token" in pl or "api" in pl) else (
                "snmp_community" if "community" in pl else (
                    "private_key" if "private" in pl else "password"
                )
            )
        )
        _bump(categories, cat)
        if extract_indicators:
            indicators.append(classify_secret_indicator(val, cat, prefix.strip()[:40]))
        if m.group(2) is not None:
            return f'{prefix}"{REDACTED_TAG.format(category=cat.upper())}"'
        if m.group(3) is not None:
            return f"{prefix}'{REDACTED_TAG.format(category=cat.upper())}'"
        return f"{prefix}{REDACTED_TAG.format(category=cat.upper())}"

    out = _JSON_SECRET_PATTERN.sub(_replace_json, out)

    def _replace_aws(m: re.Match[str]) -> str:
        _bump(categories, "api_token")
        return REDACTED_TAG.format(category="AWS_ACCESS_KEY")

    out = _AWS_KEY_PATTERN.sub(_replace_aws, out)

    def _replace_bearer(m: re.Match[str]) -> str:
        _bump(categories, "api_token")
        return f"{m.group(1)}{REDACTED_TAG.format(category='BEARER_TOKEN')}"

    out = _BEARER_PATTERN.sub(_replace_bearer, out)

    total = sum(categories.values())
    return RedactionResult(
        redacted_text=out,
        total_redacted=total,
        categories=categories,
        indicators=indicators,
    )
