from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import UTC, datetime
from typing import Any

from azure.core.exceptions import AzureError, HttpResponseError
from azure.mgmt.network import NetworkManagementClient
from azure.mgmt.storage import StorageManagementClient
from google.api_core.exceptions import GoogleAPICallError
from google.cloud import compute_v1, storage
from pydantic import BaseModel, Field

from backend.app.services.auth.models import (
    AuthProfile,
    PermissionCheckStatus,
    PreflightReport,
    ProviderType,
)
from backend.app.services.evaluators.base import ResourceRecord


class DiscoveryResult(BaseModel):
    provider: str
    scope_id: str
    resources: list[ResourceRecord] = Field(default_factory=list)
    granted_permissions: list[str] = Field(default_factory=list)
    coverage_percentage: float = 0.0
    warnings: list[str] = Field(default_factory=list)


def extract_granted_permissions(preflight: PreflightReport) -> set[str]:
    """Map pre-flight permission probes into capability keys used by evaluators."""
    if not preflight.authenticated:
        return set()

    granted: set[str] = set()
    for probe in preflight.probes:
        if probe.status != PermissionCheckStatus.GRANTED:
            continue
        action_lower = probe.action.lower()
        service_lower = probe.service.lower()

        if service_lower in {"iam", "iam_credentials"} or "iam" in action_lower:
            granted.add("iam:read")
        if (
            service_lower in {"s3", "storage", "resources", "keyvault", "security"}
            or "bucket" in action_lower
            or "storage" in action_lower
            or "resourcegroups" in action_lower
            or "vault" in action_lower
            or "pricing" in action_lower
        ):
            granted.add("storage:read")
        if (
            service_lower in {"ec2", "network", "vpc", "compute", "cloudresourcemanager"}
            or "security_group" in action_lower
            or "firewall" in action_lower
            or "projects.get" in action_lower
        ):
            granted.add("network:read")
        if service_lower == "core" and "pods" in action_lower:
            granted.add("k8s:pods:read")
        if (
            service_lower in {"rbac", "rbac.authorization.k8s.io"}
            or "rolebindings" in action_lower
            or "clusterrolebindings" in action_lower
        ):
            granted.add("k8s:rbac:read")
    return granted


def _compute_age_days(created_time: Any) -> int:
    if created_time is None:
        return 0
    if isinstance(created_time, (int, float)):
        return max(0, int(created_time))
    if isinstance(created_time, datetime):
        dt = created_time if created_time.tzinfo else created_time.replace(tzinfo=UTC)
        return max(0, (datetime.now(UTC) - dt.astimezone(UTC)).days)
    if isinstance(created_time, str):
        try:
            dt = datetime.fromisoformat(created_time.replace("Z", "+00:00"))
            dt_utc = dt if dt.tzinfo else dt.replace(tzinfo=UTC)
            return max(0, (datetime.now(UTC) - dt_utc.astimezone(UTC)).days)
        except ValueError:
            return 0
    return 0


class BaseResourceCollector(ABC):
    def __init__(self, profile: AuthProfile) -> None:
        self.profile = profile

    @abstractmethod
    def collect(self, session_or_client: Any, preflight: PreflightReport) -> DiscoveryResult:
        """Collect and normalize resources into ResourceRecord instances."""


class AwsResourceCollector(BaseResourceCollector):
    """Collects S3 buckets, security groups, and IAM roles via Boto3 session."""

    def collect(self, session_or_client: Any, preflight: PreflightReport) -> DiscoveryResult:
        granted = extract_granted_permissions(preflight)
        resources: list[ResourceRecord] = []
        warnings: list[str] = list(preflight.warnings)

        if "storage:read" in granted:
            try:
                s3 = session_or_client.client("s3")
                buckets_resp = s3.list_buckets()
                for b in buckets_resp.get("Buckets", []):
                    name = b.get("Name", "")
                    if not name:
                        continue
                    block_public = True
                    is_public = False
                    try:
                        pab = s3.get_public_access_block(Bucket=name)
                        cfg = pab.get("PublicAccessBlockConfiguration", {})
                        block_public = all(
                            bool(cfg.get(k, False))
                            for k in (
                                "BlockPublicAcls",
                                "IgnorePublicAcls",
                                "BlockPublicPolicy",
                                "RestrictPublicBuckets",
                            )
                        )
                    except Exception:
                        block_public = False

                    try:
                        status_resp = s3.get_bucket_policy_status(Bucket=name)
                        is_public = bool(status_resp.get("PolicyStatus", {}).get("IsPublic", False))
                    except Exception:
                        is_public = False

                    resources.append(
                        ResourceRecord(
                            provider="aws",
                            scope_id=self.profile.scope_id,
                            resource_type="s3_bucket",
                            resource_id=f"arn:aws:s3:::{name}",
                            region=self.profile.aws_region,
                            attributes={
                                "bucket_name": name,
                                "public_access": is_public,
                                "block_public_access": block_public,
                            },
                        )
                    )
            except Exception as exc:
                warnings.append(f"AWS S3 discovery error: {exc}")

        if "network:read" in granted:
            try:
                ec2 = session_or_client.client("ec2", region_name=self.profile.aws_region)
                sgs_resp = ec2.describe_security_groups()
                for sg in sgs_resp.get("SecurityGroups", []):
                    sg_id = sg.get("GroupId", "")
                    ingress_rules: list[dict[str, Any]] = []
                    for perm in sg.get("IpPermissions", []):
                        cidrs = [
                            r.get("CidrIp")
                            for r in perm.get("IpRanges", [])
                            if r.get("CidrIp")
                        ] + [
                            r.get("CidrIpv6")
                            for r in perm.get("Ipv6Ranges", [])
                            if r.get("CidrIpv6")
                        ]
                        ingress_rules.append(
                            {
                                "protocol": perm.get("IpProtocol"),
                                "from_port": perm.get("FromPort"),
                                "to_port": perm.get("ToPort"),
                                "cidrs": cidrs,
                            }
                        )
                    resources.append(
                        ResourceRecord(
                            provider="aws",
                            scope_id=self.profile.scope_id,
                            resource_type="security_group",
                            resource_id=sg_id,
                            region=self.profile.aws_region,
                            attributes={
                                "group_name": sg.get("GroupName"),
                                "vpc_id": sg.get("VpcId"),
                                "ingress_rules": ingress_rules,
                            },
                        )
                    )
            except Exception as exc:
                warnings.append(f"AWS EC2 security group discovery error: {exc}")

        if "iam:read" in granted:
            try:
                iam = session_or_client.client("iam")
                roles_resp = iam.list_roles()
                for role in roles_resp.get("Roles", []):
                    role_name = role.get("RoleName", "")
                    arn = role.get("Arn", f"arn:aws:iam::{self.profile.scope_id}:role/{role_name}")
                    resources.append(
                        ResourceRecord(
                            provider="aws",
                            scope_id=self.profile.scope_id,
                            resource_type="iam_role",
                            resource_id=arn,
                            region="global",
                            attributes={
                                "role_name": role_name,
                                "assume_role_policy_document": role.get("AssumeRolePolicyDocument", {}),
                                "allowed_actions": [],
                                "allowed_resources": [],
                            },
                        )
                    )
            except Exception as exc:
                warnings.append(f"AWS IAM role discovery error: {exc}")

        return DiscoveryResult(
            provider="aws",
            scope_id=self.profile.scope_id,
            resources=resources,
            granted_permissions=sorted(granted),
            coverage_percentage=preflight.coverage_percentage,
            warnings=warnings,
        )


class AzureResourceCollector(BaseResourceCollector):
    """Collects Azure Storage Accounts, NSGs, Key Vaults, and Defender pricing plans."""

    def __init__(
        self,
        profile: AuthProfile,
        storage_client: Any | None = None,
        network_client: Any | None = None,
        keyvault_client: Any | None = None,
        security_client: Any | None = None,
    ) -> None:
        super().__init__(profile)
        self._storage_client = storage_client
        self._network_client = network_client
        self._keyvault_client = keyvault_client
        self._security_client = security_client

    def collect(self, session_or_client: Any, preflight: PreflightReport) -> DiscoveryResult:
        granted = extract_granted_permissions(preflight)
        resources: list[ResourceRecord] = []
        warnings: list[str] = list(preflight.warnings)

        if "storage:read" in granted:
            try:
                storage_client = self._storage_client or StorageManagementClient(
                    session_or_client, self.profile.scope_id
                )
                for acct in storage_client.storage_accounts.list():
                    acct_id = getattr(acct, "id", None) or getattr(acct, "name", "unknown-storage")
                    allow_blob_public = bool(getattr(acct, "allow_blob_public_access", False))
                    resources.append(
                        ResourceRecord(
                            provider="azure",
                            scope_id=self.profile.scope_id,
                            resource_type="blob_container",
                            resource_id=acct_id,
                            region=getattr(acct, "location", None),
                            attributes={
                                "account_name": getattr(acct, "name", ""),
                                "public_access": allow_blob_public,
                                "block_public_access": not allow_blob_public,
                            },
                        )
                    )
            except (HttpResponseError, AzureError) as exc:
                warnings.append(f"Azure storage account discovery error: {exc}")

            if self._keyvault_client is not None:
                try:
                    for vault in self._keyvault_client.vaults.list_by_subscription():
                        props = getattr(vault, "properties", None)
                        vault_id = getattr(vault, "id", None) or getattr(vault, "name", "unknown-kv")
                        resources.append(
                            ResourceRecord(
                                provider="azure",
                                scope_id=self.profile.scope_id,
                                resource_type="azure_key_vault",
                                resource_id=vault_id,
                                region=getattr(vault, "location", None),
                                attributes={
                                    "vault_name": getattr(vault, "name", ""),
                                    "soft_delete_enabled": bool(getattr(props, "enable_soft_delete", True)),
                                    "purge_protection_enabled": bool(getattr(props, "enable_purge_protection", False)),
                                },
                            )
                        )
                except (HttpResponseError, AzureError) as exc:
                    warnings.append(f"Azure Key Vault discovery error: {exc}")

            if self._security_client is not None:
                try:
                    for pricing in self._security_client.pricings.list():
                        p_id = getattr(pricing, "id", None) or getattr(pricing, "name", "unknown-pricing")
                        plan_name = getattr(pricing, "name", "Unknown")
                        tier = getattr(pricing, "pricing_tier", "Free")
                        resources.append(
                            ResourceRecord(
                                provider="azure",
                                scope_id=self.profile.scope_id,
                                resource_type="azure_defender_plan",
                                resource_id=p_id,
                                region=self.profile.azure_region,
                                attributes={
                                    "plan_name": plan_name,
                                    "pricing_tier": tier,
                                },
                            )
                        )
                except (HttpResponseError, AzureError) as exc:
                    warnings.append(f"Azure Defender pricing discovery error: {exc}")

        if "network:read" in granted:
            try:
                network_client = self._network_client or NetworkManagementClient(
                    session_or_client, self.profile.scope_id
                )
                for nsg in network_client.network_security_groups.list_all():
                    nsg_id = getattr(nsg, "id", None) or getattr(nsg, "name", "unknown-nsg")
                    ingress_rules: list[dict[str, Any]] = []
                    for rule in getattr(nsg, "security_rules", []) or []:
                        direction = str(getattr(rule, "direction", "")).lower()
                        access = str(getattr(rule, "access", "")).lower()
                        if direction != "inbound" or access != "allow":
                            continue
                        prefixes = list(getattr(rule, "source_address_prefixes", []) or [])
                        single_prefix = getattr(rule, "source_address_prefix", None)
                        if single_prefix and single_prefix not in prefixes:
                            prefixes.append(single_prefix)

                        port_range = str(getattr(rule, "destination_port_range", "") or "")
                        parsed_port: int | None = int(port_range) if port_range.isdigit() else None
                        ingress_rules.append(
                            {
                                "protocol": getattr(rule, "protocol", None),
                                "from_port": parsed_port,
                                "to_port": parsed_port,
                                "cidrs": prefixes,
                            }
                        )

                    resources.append(
                        ResourceRecord(
                            provider="azure",
                            scope_id=self.profile.scope_id,
                            resource_type="nsg",
                            resource_id=nsg_id,
                            region=getattr(nsg, "location", None),
                            attributes={
                                "nsg_name": getattr(nsg, "name", ""),
                                "ingress_rules": ingress_rules,
                            },
                        )
                    )
            except (HttpResponseError, AzureError) as exc:
                warnings.append(f"Azure NSG discovery error: {exc}")

        return DiscoveryResult(
            provider="azure",
            scope_id=self.profile.scope_id,
            resources=resources,
            granted_permissions=sorted(granted),
            coverage_percentage=preflight.coverage_percentage,
            warnings=warnings,
        )


class GcpResourceCollector(BaseResourceCollector):
    """Collects GCP GCS buckets, VPC firewalls, service account keys, and IAM audit configs."""

    def __init__(
        self,
        profile: AuthProfile,
        storage_client: Any | None = None,
        firewall_client: Any | None = None,
        iam_admin_client: Any | None = None,
        crm_client: Any | None = None,
    ) -> None:
        super().__init__(profile)
        self._storage_client = storage_client
        self._firewall_client = firewall_client
        self._iam_admin_client = iam_admin_client
        self._crm_client = crm_client

    def collect(self, session_or_client: Any, preflight: PreflightReport) -> DiscoveryResult:
        granted = extract_granted_permissions(preflight)
        resources: list[ResourceRecord] = []
        warnings: list[str] = list(preflight.warnings)

        if "storage:read" in granted:
            try:
                gcs_client = self._storage_client or storage.Client(
                    project=self.profile.scope_id, credentials=session_or_client
                )
                for bucket in gcs_client.list_buckets(project=self.profile.scope_id):
                    bucket_name = getattr(bucket, "name", "unknown-bucket")
                    is_public = False
                    uniform_access = bool(
                        getattr(getattr(bucket, "iam_configuration", None), "uniform_bucket_level_access_enabled", False)
                    )
                    try:
                        policy = bucket.get_iam_policy(requested_policy_version=3)
                        for binding in getattr(policy, "bindings", []) or []:
                            members = set(binding.get("members", []) if isinstance(binding, dict) else getattr(binding, "members", []))
                            if {"allUsers", "allAuthenticatedUsers"} & members:
                                is_public = True
                                break
                    except (GoogleAPICallError, AzureError):
                        warnings.append(f"Unable to read IAM policy for GCS bucket '{bucket_name}'.")

                    resources.append(
                        ResourceRecord(
                            provider="gcp",
                            scope_id=self.profile.scope_id,
                            resource_type="gcs_bucket",
                            resource_id=f"gs://{bucket_name}",
                            region=getattr(bucket, "location", None),
                            attributes={
                                "bucket_name": bucket_name,
                                "public_access": is_public,
                                "block_public_access": uniform_access and not is_public,
                            },
                        )
                    )
            except GoogleAPICallError as exc:
                warnings.append(f"GCP Cloud Storage discovery error: {exc}")

        if "network:read" in granted:
            try:
                fw_client = self._firewall_client or compute_v1.FirewallsClient(
                    credentials=session_or_client
                )
                for fw in fw_client.list(project=self.profile.scope_id):
                    direction = str(getattr(fw, "direction", "")).upper()
                    if direction and direction != "INGRESS":
                        continue
                    source_ranges = list(getattr(fw, "source_ranges", []) or [])
                    ingress_rules: list[dict[str, Any]] = []
                    for allowed in getattr(fw, "allowed", []) or []:
                        ports = list(getattr(allowed, "ports", []) or [])
                        if not ports:
                            ingress_rules.append(
                                {
                                    "protocol": getattr(allowed, "I_p_protocol", None) or getattr(allowed, "ip_protocol", None),
                                    "from_port": None,
                                    "to_port": None,
                                    "cidrs": source_ranges,
                                }
                            )
                        for p in ports:
                            port_num = int(p) if str(p).isdigit() else None
                            ingress_rules.append(
                                {
                                    "protocol": getattr(allowed, "I_p_protocol", None) or getattr(allowed, "ip_protocol", None),
                                    "from_port": port_num,
                                    "to_port": port_num,
                                    "cidrs": source_ranges,
                                }
                            )

                    resources.append(
                        ResourceRecord(
                            provider="gcp",
                            scope_id=self.profile.scope_id,
                            resource_type="firewall_rule",
                            resource_id=getattr(fw, "name", "unknown-firewall"),
                            region="global",
                            attributes={
                                "network": getattr(fw, "network", None),
                                "disabled": bool(getattr(fw, "disabled", False)),
                                "ingress_rules": ingress_rules,
                            },
                        )
                    )
            except GoogleAPICallError as exc:
                warnings.append(f"GCP firewall discovery error: {exc}")

        if "iam:read" in granted:
            if self._iam_admin_client is not None:
                try:
                    sas = self._iam_admin_client.list_service_accounts(name=f"projects/{self.profile.scope_id}")
                    for sa in sas:
                        sa_name = getattr(sa, "name", "")
                        keys = self._iam_admin_client.list_service_account_keys(name=sa_name)
                        for key in keys:
                            key_type = str(getattr(key, "key_type", "USER_MANAGED")).upper()
                            age_days = _compute_age_days(
                                getattr(key, "age_days", None) or getattr(key, "valid_after_time", None)
                            )
                            resources.append(
                                ResourceRecord(
                                    provider="gcp",
                                    scope_id=self.profile.scope_id,
                                    resource_type="gcp_service_account_key",
                                    resource_id=getattr(key, "name", f"{sa_name}/keys/unknown"),
                                    region="global",
                                    attributes={
                                        "key_type": key_type,
                                        "age_days": age_days,
                                    },
                                )
                            )
                except GoogleAPICallError as exc:
                    warnings.append(f"GCP IAM service account key discovery error: {exc}")

            if self._crm_client is not None:
                try:
                    policy = self._crm_client.get_iam_policy(resource=f"projects/{self.profile.scope_id}")
                    audit_configs = list(getattr(policy, "audit_configs", []) or [])
                    data_read = False
                    data_write = False
                    for cfg in audit_configs:
                        for log_cfg in getattr(cfg, "audit_log_configs", []) or []:
                            log_type = str(getattr(log_cfg, "log_type", "")).upper()
                            if "DATA_READ" in log_type:
                                data_read = True
                            if "DATA_WRITE" in log_type:
                                data_write = True
                    resources.append(
                        ResourceRecord(
                            provider="gcp",
                            scope_id=self.profile.scope_id,
                            resource_type="gcp_audit_config",
                            resource_id=f"projects/{self.profile.scope_id}/auditConfigs/allServices",
                            region="global",
                            attributes={
                                "data_read_enabled": data_read,
                                "data_write_enabled": data_write,
                            },
                        )
                    )
                except GoogleAPICallError as exc:
                    warnings.append(f"GCP project IAM audit policy discovery error: {exc}")

        return DiscoveryResult(
            provider="gcp",
            scope_id=self.profile.scope_id,
            resources=resources,
            granted_permissions=sorted(granted),
            coverage_percentage=preflight.coverage_percentage,
            warnings=warnings,
        )


class KubernetesResourceCollector(BaseResourceCollector):
    """Collects Pods, PodSecurity attributes, and RBAC bindings via Kubernetes client APIs."""

    def __init__(
        self,
        profile: AuthProfile,
        core_api: Any | None = None,
        rbac_api: Any | None = None,
    ) -> None:
        super().__init__(profile)
        self._core_api = core_api
        self._rbac_api = rbac_api

    def collect(self, session_or_client: Any, preflight: PreflightReport) -> DiscoveryResult:
        granted = extract_granted_permissions(preflight)
        resources: list[ResourceRecord] = []
        warnings: list[str] = list(preflight.warnings)

        if "k8s:pods:read" in granted:
            try:
                api = self._core_api
                if api is None:
                    from kubernetes import client

                    api = client.CoreV1Api(session_or_client)

                pod_list = api.list_pod_for_all_namespaces()
                for pod in getattr(pod_list, "items", []):
                    ns = getattr(getattr(pod, "metadata", None), "namespace", "default")
                    name = getattr(getattr(pod, "metadata", None), "name", "unknown")
                    spec = getattr(pod, "spec", None)
                    containers = getattr(spec, "containers", []) or []
                    volumes = getattr(spec, "volumes", []) or []

                    privileged = False
                    allow_priv_esc = False
                    run_as_non_root = getattr(getattr(spec, "security_context", None), "run_as_non_root", None)
                    run_as_user = getattr(getattr(spec, "security_context", None), "run_as_user", None)
                    added_caps: list[str] = []
                    secret_env_refs: list[str] = []

                    for c in containers:
                        sc = getattr(c, "security_context", None)
                        if bool(getattr(sc, "privileged", False)):
                            privileged = True
                        if bool(getattr(sc, "allow_privilege_escalation", False)):
                            allow_priv_esc = True
                        if run_as_non_root is None and getattr(sc, "run_as_non_root", None) is not None:
                            run_as_non_root = getattr(sc, "run_as_non_root", None)
                        if run_as_user is None and getattr(sc, "run_as_user", None) is not None:
                            run_as_user = getattr(sc, "run_as_user", None)

                        caps = getattr(getattr(sc, "capabilities", None), "add", None) or []
                        added_caps.extend(str(x) for x in caps)

                        for env_var in getattr(c, "env", None) or []:
                            val_from = getattr(env_var, "value_from", None)
                            sec_key_ref = getattr(val_from, "secret_key_ref", None)
                            if sec_key_ref is not None:
                                secret_env_refs.append(
                                    str(getattr(sec_key_ref, "name", None) or getattr(env_var, "name", "secret_env"))
                                )

                        for env_from_item in getattr(c, "env_from", None) or []:
                            sec_ref = getattr(env_from_item, "secret_ref", None)
                            if sec_ref is not None:
                                secret_env_refs.append(str(getattr(sec_ref, "name", "secret_env_from")))

                    uses_host_path = any(getattr(v, "host_path", None) is not None for v in volumes)

                    resources.append(
                        ResourceRecord(
                            provider="kubernetes",
                            scope_id=self.profile.scope_id,
                            resource_type="k8s_pod",
                            resource_id=f"{ns}/{name}",
                            region=None,
                            attributes={
                                "namespace": ns,
                                "pod_name": name,
                                "privileged": privileged,
                                "uses_host_path": uses_host_path,
                                "host_network": bool(getattr(spec, "host_network", False)),
                                "host_pid": bool(getattr(spec, "host_pid", False)),
                                "host_ipc": bool(getattr(spec, "host_ipc", False)),
                                "allow_privilege_escalation": allow_priv_esc,
                                "run_as_non_root": run_as_non_root,
                                "run_as_user": run_as_user,
                                "capabilities_add": added_caps,
                                "secret_env_refs": secret_env_refs,
                                "automount_service_account_token": bool(
                                    getattr(spec, "automount_service_account_token", False)
                                ),
                            },
                        )
                    )
            except Exception as exc:
                warnings.append(f"Kubernetes pod discovery error: {exc}")

        if "k8s:rbac:read" in granted:
            try:
                rbac = self._rbac_api
                if rbac is None:
                    from kubernetes import client

                    rbac = client.RbacAuthorizationV1Api(session_or_client)

                crbs = getattr(rbac.list_cluster_role_binding(), "items", []) or []
                for crb in crbs:
                    meta = getattr(crb, "metadata", None)
                    binding_name = getattr(meta, "name", "unknown-crb")
                    role_ref = getattr(crb, "role_ref", None)
                    role_name = getattr(role_ref, "name", "")
                    subjects = [
                        f"{getattr(s, 'kind', 'Subject')}:{getattr(s, 'name', '')}"
                        for s in (getattr(crb, "subjects", None) or [])
                    ]
                    resources.append(
                        ResourceRecord(
                            provider="kubernetes",
                            scope_id=self.profile.scope_id,
                            resource_type="k8s_role_binding",
                            resource_id=f"clusterrolebinding/{binding_name}",
                            region=None,
                            attributes={
                                "binding_name": binding_name,
                                "role_name": role_name,
                                "subjects": subjects,
                                "verbs": ["*"] if str(role_name).lower() == "cluster-admin" else [],
                                "resources": ["*"] if str(role_name).lower() == "cluster-admin" else [],
                            },
                        )
                    )
            except Exception as exc:
                warnings.append(f"Kubernetes RBAC discovery error: {exc}")

        return DiscoveryResult(
            provider="kubernetes",
            scope_id=self.profile.scope_id,
            resources=resources,
            granted_permissions=sorted(granted),
            coverage_percentage=preflight.coverage_percentage,
            warnings=warnings,
        )


def get_collector(profile: AuthProfile) -> BaseResourceCollector:
    if profile.provider == ProviderType.AWS:
        return AwsResourceCollector(profile)
    if profile.provider == ProviderType.AZURE:
        return AzureResourceCollector(profile)
    if profile.provider == ProviderType.GCP:
        return GcpResourceCollector(profile)
    if profile.provider == ProviderType.KUBERNETES:
        return KubernetesResourceCollector(profile)
    raise ValueError(f"Unsupported provider '{profile.provider.value}'.")
