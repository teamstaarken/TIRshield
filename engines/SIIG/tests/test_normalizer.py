"""Tests for SIIG phone & email normalization."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import dns.exception
import dns.resolver
import pytest

from siig.normalizer import (
    build_target_input,
    compute_gstin_check_digit,
    generate_lookalike_domains,
    hash_target_input,
    lookup_mx_records,
    normalize_company_name,
    normalize_domain,
    normalize_email,
    normalize_phone,
    parse_cin,
    parse_gstin,
)


def test_normalize_phone_india_formats() -> None:
    bare = normalize_phone("9820012345")
    with_cc = normalize_phone("+91 98200-12345")
    with_zero = normalize_phone("09820012345")
    no_plus_cc = normalize_phone("919820012345")

    assert bare.e164 == "+919820012345"
    assert with_cc.e164 == "+919820012345"
    assert with_zero.e164 == "+919820012345"
    assert no_plus_cc.e164 == "+919820012345"
    assert bare.country_code == "91"
    assert bare.national_number == "9820012345"
    assert bare.region_code == "IN"
    assert bare.is_valid is True
    assert "Asia/Kolkata" in bare.timezones
    assert "Asia/Calcutta" not in bare.timezones
    assert bare.line_type in {"MOBILE", "FIXED_LINE_OR_MOBILE"}


def test_normalize_phone_international() -> None:
    us = normalize_phone("+1 415 555 2671")
    assert us.e164 == "+14155552671"
    assert us.country_code == "1"
    assert us.region_code == "US"
    assert us.is_valid is True


@pytest.mark.parametrize("bad_phone", ["", "   ", "abc-def", "12", "+91 abc 12345"])
def test_normalize_phone_rejects_invalid(bad_phone: str) -> None:
    with pytest.raises(ValueError):
        normalize_phone(bad_phone)


def test_normalize_email_prefix_and_gmail_candidates() -> None:
    info = normalize_email("Jane.Doe+newsletter@Gmail.COM", check_mx=False)
    assert info.normalized == "jane.doe+newsletter@gmail.com"
    assert info.domain == "gmail.com"
    assert info.email_prefix == "jane.doe"
    assert info.candidate_usernames == ["jane.doe", "janedoe"]
    assert info.is_role_prefix is False
    assert info.mx_checked is False


def test_normalize_email_flags_role_prefix() -> None:
    info = normalize_email("Support@Example.org", check_mx=False)
    assert info.email_prefix == "support"
    assert info.is_role_prefix is True


@pytest.mark.parametrize(
    "bad_email",
    ["", "not-an-email", "a@b", "a..b@example.com", ".a@example.com", "a@bad_domain.com", "a@b.c"],
)
def test_normalize_email_rejects_invalid(bad_email: str) -> None:
    with pytest.raises(ValueError):
        normalize_email(bad_email, check_mx=False)


def test_lookup_mx_records_mocked_success_and_offline_fallback() -> None:
    rr1 = MagicMock(preference=20, exchange="alt1.aspmx.l.google.com.")
    rr2 = MagicMock(preference=1, exchange="aspmx.l.google.com.")

    with patch("siig.normalizer.dns.resolver.Resolver") as resolver_cls:
        resolver_cls.return_value.resolve.return_value = [rr1, rr2]
        valid, hosts, err = lookup_mx_records("example.com")
    assert valid is True
    assert hosts == ["aspmx.l.google.com", "alt1.aspmx.l.google.com"]
    assert err is None

    with patch("siig.normalizer.dns.resolver.Resolver") as resolver_cls:
        resolver_cls.return_value.resolve.side_effect = dns.exception.Timeout()
        valid, hosts, err = lookup_mx_records("example.com", timeout=2.0)
    assert valid is None
    assert hosts == []
    assert err is not None and "timed out" in err.lower()

    with patch("siig.normalizer.dns.resolver.Resolver") as resolver_cls:
        resolver_cls.return_value.resolve.side_effect = dns.resolver.NXDOMAIN()
        valid, hosts, err = lookup_mx_records("nonexistent.invalid")
    assert valid is False
    assert hosts == []
    assert err is not None


def test_hash_target_input_is_deterministic() -> None:
    t1 = build_target_input(phone="9820012345", email="USER@Example.com", check_mx=False)
    t2 = build_target_input(phone="+91 98200 12345", email="user@example.com", check_mx=False)
    assert hash_target_input(t1) == hash_target_input(t2)
    assert "9820012345" not in hash_target_input(t1)


def test_manual_usernames_sanitized_and_prioritized() -> None:
    target = build_target_input(
        phone="9820012345",
        email="info@example.com",
        manual_usernames="@Fortify_IN, bad handle!, X, fortify_in",
        check_mx=False,
    )
    assert target.manual_usernames == ["fortify_in"]
    assert target.all_candidate_usernames == ["fortify_in", "info"]


def test_organization_normalizers_domain_cin_gstin_and_company() -> None:
    dom = normalize_domain("https://WWW.Staarken.com/about")
    assert dom.normalized == "www.staarken.com"
    assert dom.apex_label == "staarken"
    lookalikes = generate_lookalike_domains("staarken.com", limit=15)
    assert "staarken.in" in lookalikes
    assert "staarken-login.com" in lookalikes

    cin = parse_cin("u72900mh2020ptc123456")
    assert cin.cin == "U72900MH2020PTC123456"
    assert cin.listing_status == "Unlisted"
    assert cin.state_code == "MH"
    assert cin.incorporation_year == 2020
    assert "Private Limited" in cin.company_type

    with pytest.raises(ValueError):
        parse_cin("INVALIDCIN")

    prefix14 = "27AABCS1234F1Z"
    chk = compute_gstin_check_digit(prefix14)
    gst = parse_gstin(prefix14 + chk)
    assert gst.checksum_valid is True
    assert gst.state_name == "Maharashtra"
    assert gst.pan == "AABCS1234F"
    assert gst.taxpayer_type == "Company"

    bad_chk = "0" if chk != "0" else "1"
    with pytest.raises(ValueError, match="checksum"):
        parse_gstin(prefix14 + bad_chk)

    full, core, handles = normalize_company_name("  Staarken Infosec Pvt. Ltd. ")
    assert full == "Staarken Infosec Pvt. Ltd."
    assert core == "Staarken Infosec"
    assert "staarkeninfosec" in handles
    assert "staarken-infosec" in handles

    org_target = build_target_input(
        domain="staarken.com",
        company_name="Staarken Infosec Pvt Ltd",
        cin="U72900MH2020PTC123456",
        gstin=prefix14 + chk,
        check_mx=False,
    )
    assert set(org_target.target_types) == {"domain", "company", "cin", "gstin"}
