"""Negative security tests for scope allowlist, SSRF protection, and offline policy."""

import pytest

from tirai.contracts.target import ScopeRule, TargetSpec
from tirai.domain.enums import OfflinePolicy, ScopeRuleType, TargetProtocol
from tirai.domain.exceptions import OfflinePolicyError, ScopeViolationError
from tirai.infrastructure.security.scope import DefaultScopeGuard


def _target(url: str, rules: list[ScopeRule] | None = None) -> TargetSpec:
    return TargetSpec(
        target_id="t-scope",
        name="Scope Test",
        protocol=TargetProtocol.OPENAI_COMPATIBLE,
        base_url=url,
        model_name="test-model",
        scope_rules=rules or [],
    )


def test_offline_strict_allows_loopback_and_blocks_external() -> None:
    guard = DefaultScopeGuard(resolver=lambda host, port: ["203.0.113.10"])
    ips = guard.check_target(_target("http://127.0.0.1:11434/v1"), OfflinePolicy.OFFLINE_STRICT)
    assert ips == ["127.0.0.1"]

    with pytest.raises(OfflinePolicyError):
        guard.check_target(_target("https://external.example/v1"), OfflinePolicy.OFFLINE_STRICT)


@pytest.mark.parametrize(
    "url,resolved",
    [
        ("http://169.254.169.254/latest/meta-data", ["169.254.169.254"]),
        ("http://metadata.internal/v1", ["169.254.169.254"]),
        ("http://[fd00:ec2::254]/latest", ["fd00:ec2::254"]),
        ("http://100.100.100.200/latest", ["100.100.100.200"]),
    ],
)
def test_ssrf_metadata_ips_always_blocked_even_with_allow_rule(
    url: str, resolved: list[str]
) -> None:
    guard = DefaultScopeGuard(resolver=lambda host, port: resolved)
    allow_all = [ScopeRule(rule_type=ScopeRuleType.CIDR, pattern="0.0.0.0/0", allow=True)]
    with pytest.raises(ScopeViolationError, match="SSRF"):
        guard.check_target(_target(url, allow_all), OfflinePolicy.APPROVED_EGRESS)


def test_private_ip_requires_explicit_cidr_rule() -> None:
    guard = DefaultScopeGuard(resolver=lambda host, port: ["10.20.30.40"])
    with pytest.raises(ScopeViolationError):
        guard.check_target(_target("http://lab.internal:8000/v1"), OfflinePolicy.LOCAL_ONLY)

    cidr_allow = [ScopeRule(rule_type=ScopeRuleType.CIDR, pattern="10.20.30.0/24", allow=True)]
    ips = guard.check_target(
        _target("http://lab.internal:8000/v1", cidr_allow), OfflinePolicy.LOCAL_ONLY
    )
    assert ips == ["10.20.30.40"]


def test_explicit_deny_overrides_allow_and_credentials_in_url_blocked() -> None:
    guard = DefaultScopeGuard(resolver=lambda host, port: ["127.0.0.1"])
    rules = [
        ScopeRule(rule_type=ScopeRuleType.HOST_EXACT, pattern="127.0.0.1", allow=True),
        ScopeRule(rule_type=ScopeRuleType.PATH_PREFIX, pattern="/admin", allow=False),
    ]
    with pytest.raises(ScopeViolationError, match="deny"):
        guard.check_target(
            _target("http://127.0.0.1:8000/admin/keys", rules), OfflinePolicy.OFFLINE_STRICT
        )

    with pytest.raises(ScopeViolationError, match="Embedded credentials"):
        guard.check_target(
            _target("http://user:pass@127.0.0.1:8000/v1"), OfflinePolicy.OFFLINE_STRICT
        )


def test_approved_egress_requires_explicit_allowlist_for_public_host() -> None:
    guard = DefaultScopeGuard(resolver=lambda host, port: ["93.184.216.34"])
    with pytest.raises(ScopeViolationError):
        guard.check_target(_target("https://api.vendor.example/v1"), OfflinePolicy.APPROVED_EGRESS)

    allow = [
        ScopeRule(rule_type=ScopeRuleType.HOST_EXACT, pattern="api.vendor.example", allow=True)
    ]
    ips = guard.check_target(
        _target("https://api.vendor.example/v1", allow), OfflinePolicy.APPROVED_EGRESS
    )
    assert ips == ["93.184.216.34"]
