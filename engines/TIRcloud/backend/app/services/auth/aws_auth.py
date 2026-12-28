from __future__ import annotations

from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from backend.app.services.auth.base import BaseCloudAuthenticator
from backend.app.services.auth.models import (
    AuthProfile,
    CloudAuthError,
    PermissionCheckStatus,
    PermissionProbeResult,
    PreflightReport,
)


class AwsAuthenticator(BaseCloudAuthenticator):
    def __init__(self, profile: AuthProfile, sts_client: Any | None = None) -> None:
        super().__init__(profile)
        self._sts_client = sts_client

    def authenticate(self) -> boto3.Session:
        try:
            base_session = boto3.Session(region_name=self.profile.aws_region)
            if self.profile.aws_role_arn:
                sts = self._sts_client or base_session.client("sts")
                assume_args: dict[str, Any] = {
                    "RoleArn": self.profile.aws_role_arn,
                    "RoleSessionName": self.profile.aws_session_name,
                }
                if self.profile.aws_external_id:
                    assume_args["ExternalId"] = self.profile.aws_external_id

                response = sts.assume_role(**assume_args)
                creds = response["Credentials"]
                return boto3.Session(
                    aws_access_key_id=creds["AccessKeyId"],
                    aws_secret_access_key=creds["SecretAccessKey"],
                    aws_session_token=creds["SessionToken"],
                    region_name=self.profile.aws_region,
                )
            return base_session
        except (BotoCoreError, ClientError, KeyError) as exc:
            raise CloudAuthError(f"AWS authentication failed for scope {self.profile.scope_id}: {exc}") from exc

    def run_preflight(self) -> PreflightReport:
        session = self.authenticate()
        sts = self._sts_client or session.client("sts")
        probes: list[PermissionProbeResult] = []
        warnings: list[str] = []
        identity_summary: dict[str, Any] = {}
        authenticated = False

        try:
            caller = sts.get_caller_identity()
            authenticated = True
            identity_summary = {
                "account": caller.get("Account"),
                "arn": caller.get("Arn"),
                "user_id": caller.get("UserId"),
            }
            if caller.get("Account") and caller.get("Account") != self.profile.scope_id:
                warnings.append(
                    f"Caller account ({caller.get('Account')}) differs from configured scope_id ({self.profile.scope_id})."
                )
        except (BotoCoreError, ClientError) as exc:
            return PreflightReport(
                profile_id=self.profile.profile_id,
                provider=self.profile.provider,
                scope_id=self.profile.scope_id,
                authenticated=False,
                read_only_enforced=self.profile.read_only,
                identity_summary={},
                probes=[
                    PermissionProbeResult(
                        service="sts",
                        action="sts:GetCallerIdentity",
                        status=PermissionCheckStatus.DENIED,
                        detail=str(exc),
                    )
                ],
                warnings=["STS GetCallerIdentity failed; account access could not be verified."],
            )

        # Probe lightweight read-only operations across core SOW domains
        checks: list[tuple[str, str, Any]] = [
            ("iam", "iam:ListRoles", lambda: session.client("iam").list_roles(MaxItems=1)),
            ("s3", "s3:ListAllMyBuckets", lambda: session.client("s3").list_buckets()),
            ("ec2", "ec2:DescribeSecurityGroups", lambda: session.client("ec2").describe_security_groups(MaxResults=5)),
            ("cloudtrail", "cloudtrail:DescribeTrails", lambda: session.client("cloudtrail").describe_trails(includeShadowTrails=False)),
        ]

        for service, action, fn in checks:
            try:
                fn()
                probes.append(
                    PermissionProbeResult(
                        service=service,
                        action=action,
                        status=PermissionCheckStatus.GRANTED,
                    )
                )
            except ClientError as exc:
                code = exc.response.get("Error", {}).get("Code", "ClientError")
                status = (
                    PermissionCheckStatus.DENIED
                    if code in {"AccessDenied", "UnauthorizedOperation", "AuthFailure"}
                    else PermissionCheckStatus.ERROR
                )
                probes.append(
                    PermissionProbeResult(
                        service=service,
                        action=action,
                        status=status,
                        detail=code,
                    )
                )
            except BotoCoreError as exc:
                probes.append(
                    PermissionProbeResult(
                        service=service,
                        action=action,
                        status=PermissionCheckStatus.ERROR,
                        detail=str(exc),
                    )
                )

        if any(p.status != PermissionCheckStatus.GRANTED for p in probes):
            warnings.append("One or more read-only permission probes were denied; affected checks will be marked NOT_ASSESSED.")

        return PreflightReport(
            profile_id=self.profile.profile_id,
            provider=self.profile.provider,
            scope_id=self.profile.scope_id,
            authenticated=authenticated,
            read_only_enforced=self.profile.read_only,
            identity_summary=identity_summary,
            probes=probes,
            warnings=warnings,
        )
