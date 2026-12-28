from __future__ import annotations

from typing import Any

from backend.app.services.auth.models import (
    AuthProfile,
    PermissionCheckStatus,
    PermissionProbeResult,
    PreflightReport,
    ProviderType,
)
from backend.app.services.discovery.collector import (
    AwsResourceCollector,
    extract_granted_permissions,
)


def test_aws_collector_normalizes_buckets_and_security_groups() -> None:
    profile = AuthProfile(
        profile_id="aws-collect-01",
        provider=ProviderType.AWS,
        scope_id="111122223333",
        aws_region="us-east-1",
    )
    preflight = PreflightReport(
        profile_id=profile.profile_id,
        provider=ProviderType.AWS,
        scope_id=profile.scope_id,
        authenticated=True,
        read_only_enforced=True,
        probes=[
            PermissionProbeResult(service="s3", action="s3:ListAllMyBuckets", status=PermissionCheckStatus.GRANTED),
            PermissionProbeResult(service="ec2", action="ec2:DescribeSecurityGroups", status=PermissionCheckStatus.GRANTED),
            PermissionProbeResult(service="iam", action="iam:ListRoles", status=PermissionCheckStatus.DENIED),
        ],
    )

    assert extract_granted_permissions(preflight) == {"storage:read", "network:read"}

    class FakeS3:
        def list_buckets(self) -> dict[str, Any]:
            return {"Buckets": [{"Name": "demo-public-bucket"}]}

        def get_public_access_block(self, Bucket: str) -> dict[str, Any]:
            return {
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": False,
                    "IgnorePublicAcls": False,
                    "BlockPublicPolicy": False,
                    "RestrictPublicBuckets": False,
                }
            }

        def get_bucket_policy_status(self, Bucket: str) -> dict[str, Any]:
            return {"PolicyStatus": {"IsPublic": True}}

    class FakeEc2:
        def describe_security_groups(self) -> dict[str, Any]:
            return {
                "SecurityGroups": [
                    {
                        "GroupId": "sg-0123456789abcdef0",
                        "GroupName": "open-ssh",
                        "VpcId": "vpc-111",
                        "IpPermissions": [
                            {
                                "IpProtocol": "tcp",
                                "FromPort": 22,
                                "ToPort": 22,
                                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                                "Ipv6Ranges": [],
                            }
                        ],
                    }
                ]
            }

    class FakeSession:
        def client(self, service_name: str, **kwargs: Any) -> Any:
            if service_name == "s3":
                return FakeS3()
            if service_name == "ec2":
                return FakeEc2()
            raise AssertionError(f"Unexpected client call for {service_name}")

    result = AwsResourceCollector(profile).collect(FakeSession(), preflight)
    assert len(result.resources) == 2
    assert result.resources[0].resource_type == "s3_bucket"
    assert result.resources[0].attributes["public_access"] is True
    assert result.resources[1].resource_type == "security_group"
    assert result.resources[1].attributes["ingress_rules"][0]["to_port"] == 22
