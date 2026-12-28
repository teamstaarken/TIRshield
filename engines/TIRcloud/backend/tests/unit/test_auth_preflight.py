from __future__ import annotations

from typing import Any

import pytest
from botocore.exceptions import ClientError

from backend.app.services.auth.aws_auth import AwsAuthenticator
from backend.app.services.auth.models import (
    AuthProfile,
    PermissionCheckStatus,
    ProviderType,
)


class DummyStsClient:
    def assume_role(self, **kwargs: Any) -> dict[str, Any]:
        return {
            "Credentials": {
                "AccessKeyId": "ASIA_TEST_KEY",
                "SecretAccessKey": "TEST_SECRET",
                "SessionToken": "TEST_TOKEN",
            }
        }

    def get_caller_identity(self) -> dict[str, Any]:
        return {
            "Account": "111122223333",
            "Arn": "arn:aws:sts::111122223333:assumed-role/TIRcloudReadOnly/session",
            "UserId": "AROA_TEST:session",
        }


def test_aws_preflight_handles_partial_access_denied(monkeypatch: pytest.MonkeyPatch) -> None:
    profile = AuthProfile(
        profile_id="aws-prod-01",
        provider=ProviderType.AWS,
        scope_id="111122223333",
        aws_role_arn="arn:aws:iam::111122223333:role/TIRcloudReadOnly",
        aws_external_id="staarken-ext-id-123",
    )

    class DummySession:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        def client(self, service_name: str, **kwargs: Any) -> Any:
            if service_name == "sts":
                return DummyStsClient()
            if service_name == "iam":
                class DummyIam:
                    def list_roles(self, MaxItems: int = 1) -> dict[str, Any]:
                        return {"Roles": []}
                return DummyIam()
            if service_name == "s3":
                class DummyS3:
                    def list_buckets(self) -> dict[str, Any]:
                        raise ClientError(
                            {"Error": {"Code": "AccessDenied", "Message": "Access Denied"}},
                            "ListBuckets",
                        )
                return DummyS3()

            class DummyOkClient:
                def describe_security_groups(self, **kwargs: Any) -> dict[str, Any]:
                    return {"SecurityGroups": []}

                def describe_trails(self, **kwargs: Any) -> dict[str, Any]:
                    return {"trailList": []}

            return DummyOkClient()

    monkeypatch.setattr("backend.app.services.auth.aws_auth.boto3.Session", DummySession)

    auth = AwsAuthenticator(profile, sts_client=DummyStsClient())
    report = auth.run_preflight()

    assert report.authenticated is True
    assert report.read_only_enforced is True
    assert report.coverage_percentage == 75.0
    s3_probe = next(p for p in report.probes if p.service == "s3")
    assert s3_probe.status == PermissionCheckStatus.DENIED
    assert any("NOT_ASSESSED" in w for w in report.warnings)


def test_read_only_false_is_rejected() -> None:
    profile = AuthProfile(
        profile_id="aws-bad",
        provider=ProviderType.AWS,
        scope_id="111122223333",
        read_only=False,
    )
    with pytest.raises(ValueError, match="read_only=True"):
        AwsAuthenticator(profile)
