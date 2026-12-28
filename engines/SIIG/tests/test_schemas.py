"""Tests for SIIG Pydantic v2 schemas."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from siig.normalizer import normalize_email, normalize_phone
from siig.schemas import Finding, ScanRequest, TargetInput


def test_finding_defaults_and_bounds() -> None:
    finding = Finding(
        entity_type="email",
        source_tool="email_profiles",
        platform="Gravatar",
        exists=True,
        url="https://gravatar.com/example",
        confidence=0.95,
    )
    assert finding.metadata == {}
    assert finding.error is None
    assert finding.timestamp.tzinfo is not None

    with pytest.raises(ValidationError):
        Finding(
            entity_type="email",
            source_tool="x",
            platform="y",
            confidence=1.5,
        )

    with pytest.raises(ValidationError):
        Finding(
            entity_type="invalid_entity",  # type: ignore[arg-type]
            source_tool="x",
            platform="y",
        )


def test_target_input_requires_phone_or_email() -> None:
    with pytest.raises(ValidationError, match="Provide at least one target"):
        TargetInput()

    email_info = normalize_email("Alice+tag@Example.COM", check_mx=False)
    target = TargetInput(email=email_info)
    assert target.email_prefix == "alice"
    assert target.target_types == ["email"]

    phone_info = normalize_phone("+91 98200 12345")
    both = TargetInput(phone=phone_info, email=email_info)
    assert both.target_types == ["phone", "email"]


def test_scan_request_validation() -> None:
    with pytest.raises(ValidationError):
        ScanRequest(phone="   ", email="", domain="")

    req = ScanRequest(phone="9820012345", region="in")
    assert req.phone == "9820012345"
    assert req.email is None
    assert req.region == "IN"

    org_req = ScanRequest(domain="staarken.com", company_name="Staarken Infosec Pvt Ltd")
    assert org_req.domain == "staarken.com"
    assert org_req.company_name == "Staarken Infosec Pvt Ltd"
