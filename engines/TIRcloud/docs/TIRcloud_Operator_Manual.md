# TIRcloud Operator Manual

**Product:** TIRcloud Cloud & IAM Posture Assessment Platform  
**Document status:** Operational draft for the current development snapshot  
**API version:** 0.2.0  
**Frontend package version:** 0.1.0  
**Last reviewed:** 2026-12-05

> **Release limitation:** This manual describes the code currently in this repository, not a certified product release. The automated test suite and frontend build have been run, but no live client cloud accounts, production deployment, or independent end-user acceptance test were available for this review. Do not treat example data as a real assessment or use this draft as authorization to test a client environment.
>
> **Deliverable status:** This change provides the Markdown source manual. Separate HTML/PDF editions, Excel checklists, real screenshots, and independent user-acceptance evidence have not been produced; do not represent them as complete.

## Contents

- [1. Read this before operating](#1-read-this-before-operating)
- [2. Capability and coverage status](#2-capability-and-coverage-status)
- [3. Requirements and deployment](#3-requirements-and-deployment)
- [4. Start and verify the application](#4-start-and-verify-the-application)
- [5. Users, API keys, and scope configuration](#5-users-api-keys-and-scope-configuration)
- [6. Register and approve an engagement](#6-register-and-approve-an-engagement)
- [7. Run an authorized passive assessment](#7-run-an-authorized-passive-assessment)
- [8. Safe offline demonstration with synthetic data](#8-safe-offline-demonstration-with-synthetic-data)
- [9. Review findings, inventory, and reports](#9-review-findings-inventory-and-reports)
- [10. Compare runs and check quarterly due status](#10-compare-runs-and-check-quarterly-due-status)
- [11. Exceptions and their limitations](#11-exceptions-and-their-limitations)
- [12. Manual review when a feature is not implemented](#12-manual-review-when-a-feature-is-not-implemented)
- [13. Troubleshooting](#13-troubleshooting)
- [14. Shutdown, evidence handling, and handover](#14-shutdown-evidence-handling-and-handover)
- [Appendix A. API quick reference](#appendix-a-api-quick-reference)
- [Appendix B. Training and competency checklist](#appendix-b-training-and-competency-checklist)

## 1. Read this before operating

TIRcloud currently performs **passive, read-only configuration assessment**. It does not probe public endpoints, exploit weaknesses, change cloud resources, test passwords, retrieve customer data, or validate external reachability. A finding that describes public configuration is not proof that a resource is reachable or exploitable.

Before any live assessment:

1. Obtain written client authorization and a named engagement ID. Record the approved cloud account, subscription, project, or cluster; allowed regions and resource types; assessment window; assessor; client contact; and emergency contact.
2. Have the engagement reviewed and approved by a TIRcloud administrator and the authorized client supervisor.
3. Use a purpose-built read-only identity. Never grant Owner, Administrator, cluster-admin, or write permissions just to make a check pass.
4. Confirm the configured scope and credentials with the cloud account owner. A matching account ID alone does not establish authorization.
5. Stop if the approved boundary, identity, test window, or expected read permissions are uncertain. Contact the supervisor; do not broaden scope yourself.
6. Do not paste credentials, tokens, NDA contents, customer data, or secrets into the dashboard, engagement reference, report, or support ticket.

### Critical scope limitation in this snapshot

The engagement gate checks the provider/scope and profile region before cloud authentication, and checks returned resource types/regions before saving the assessment. **The provider collectors may read metadata before that returned-resource check.** They currently query broad resources within a provider account/subscription/project/cluster and do not consistently apply the engagement's included/excluded resource types as query-time filters. Therefore, for a live connector, use it only when the signed authorization covers the collector's full read-only metadata scope. If the client authorization is narrower than that, do not run the live connector; use the manual/synthetic-data paths below and ask the supervisor to arrange a separately controlled review.

Never rely on a post-discovery rejection to prevent an API read that has already occurred.

## 2. Capability and coverage status

The connector names indicate provider support, not complete provider coverage. The automated rules run against the resource records supplied to an assessment; they do not prove that every resource or control in an account was discovered.

| Area | Available in this snapshot | Not established / not available |
|---|---|---|
| AWS | Read-only preflight; S3 bucket metadata, security groups, IAM role trust documents | Full IAM policy/identity graph, stale identities, MFA/root checks, privilege-escalation paths, complete compute/database inventory, active reachability |
| Azure | Subscription authentication; storage account metadata and network security groups | Live Key Vault/Defender clients are not wired into the default collector; Entra ID/RBAC graph, full VM/database/identity coverage, full policy/compliance coverage |
| GCP | Project authentication; GCS bucket metadata and firewall rules | Optional IAM Admin/Resource Manager clients are not wired into the default collector; service-account key/audit records and organization-wide IAM coverage are not established |
| Kubernetes | Cluster API preflight; pod security metadata, secret references (not secret values), cluster-role-binding metadata | Image CVE/SBOM scans, API-server exposure validation, admission-control and network-policy coverage |
| Rules | Wildcard privilege, risky trust policy, public storage, open ingress configuration, encryption, audit logging, storage governance, compute/database exposure, Key Vault/Defender posture, GCP key/audit posture, Kubernetes pod/RBAC/secret-reference checks | Broad attack-path correlation, exploitability, confirmed external reachability, comprehensive benchmark coverage |
| Results | Severity, confidence field, configuration-based validation status, lifecycle tracking, sanitized evidence, inventory and comparison metadata | A confidence label does not validate reachability; no automated exploit validation |
| Reports | JSON, CSV, XLSX, PDF | HTML report export |
| History | Run listing, finding lifecycle, added/removed/changed asset metadata, severity deltas | Continuous monitoring, notifications, automated scheduled runs |
| Quarterly | Calculates whether a run is due and the next quarter date | Does not create a scheduler or run assessments automatically |
| Engagements | Authorization reference, passive mode, time window, scope metadata, admin approval/revocation, run link | Does not store the NDA; does not yet constrain all collector API queries to narrower resource-type boundaries |
| Authentication | API-key roles: admin, assessor, viewer; provider SDK credential chains | User directory, SSO, tenant isolation, managed secrets vault, full audit trail of every cloud API call |
| Offline | Evaluate caller-supplied JSON resource snapshots; create reports from stored runs | No live cloud collection without the provider APIs; no separate benchmark package/import workflow |

### Automated rule IDs

The current evaluator registry contains: `IAM-WILDCARD-PRIVILEGE`, `IAM-RISKY-TRUST-POLICY`, `STORAGE-PUBLIC-EXPOSURE`, `STORAGE-GOVERNANCE-HYGIENE`, `NET-OPEN-INGRESS`, `INFRA-PUBLIC-COMPUTE-DB`, `DATA-ENCRYPTION-AT-REST`, `GOV-AUDIT-LOGGING-DISABLED`, `AZURE-KEYVAULT-DEFENDER-POSTURE`, `GCP-IAM-KEY-ROTATION-AUDIT`, `K8S-PRIVILEGED-WORKLOAD`, `K8S-POD-SECURITY-VIOLATION`, `K8S-RBAC-OVERPRIVILEGED`, and `K8S-SECRET-EXPOSURE`.

These are configuration checks over collected records, not a guarantee of full coverage. The compliance mapper contains selected mappings for CIS AWS Foundations, CIS Azure Foundations, CIS GCP Foundation, CIS Kubernetes, NIST CSF, NIST SP 800-53, and ISO/IEC 27001:2022. It does not implement every control in those frameworks and does not establish certification or organizational compliance. SOC 2 and PCI DSS mappings are not present in the current mapper.

Some evaluators can process resource fields that the default live collectors do not yet populate. In particular, do not interpret the presence of a rule ID as proof that the corresponding check ran against live-provider data. Review per-run evaluated rules, warnings, `NOT_ASSESSED` results, and resource inventory; treat missing connector data as a coverage gap.

## 3. Requirements and deployment

### Local Windows development/test setup

The API Docker image is based on Python 3.12 and the frontend Docker image on Node 20. The repository does not yet publish a fully tested Windows/Linux support matrix. Commands below are for local development; use a controlled machine and non-production credentials.

Open PowerShell in the repository root:

```powershell
Set-Location C:\Users\ADMIN\Documents\TIRcloud
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r backend\requirements.txt -r backend\requirements-dev.txt
```

If PowerShell blocks activation, use the venv interpreter directly instead of weakening the machine-wide execution policy:

```powershell
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt -r backend\requirements-dev.txt
```

Install Node.js LTS if needed. The frontend build uses the `build` script and the checked-in lockfile:

```powershell
$env:PATH = 'C:\Program Files\nodejs;' + $env:PATH
npm ci --prefix frontend
npm run build --prefix frontend
```

### Docker Compose development deployment

Docker Desktop and its engine must be running. From the repository root:

```powershell
Copy-Item .env.example .env
notepad .env
```

Set `TIRCLOUD_API_KEYS` and `TIRCLOUD_ALLOWED_SCOPES` in `.env` before startup. Use keys created for this environment, for example `local-admin-key:admin,local-assessor-key:assessor,local-viewer-key:viewer`, and list only specifically authorized scopes, for example `aws:123456789012`. Do not commit `.env`.

Start and stop the stack:

```powershell
docker compose -f infra\docker\docker-compose.yml up --build
docker compose -f infra\docker\docker-compose.yml down
```

The current Compose file includes a development database password and exposes service ports. **It is not a production-hardened deployment template.** Do not expose it to untrusted networks or use its default database password for client data. Have the platform administrator replace development defaults, restrict network access, configure backups/secrets, and review the deployment before production use.

## 4. Start and verify the application

### Start API locally

In the first PowerShell window, from the repository root:

```powershell
$env:ENV = 'development'
$env:READ_ONLY_MODE = 'true'
$env:TIRCLOUD_ALLOWED_SCOPES = 'aws:123456789012'
$env:TIRCLOUD_API_KEYS = 'local-admin-key:admin,local-assessor-key:assessor,local-viewer-key:viewer'
.\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```

Use the real authorized scope values for a live run; the sample account above is illustrative. For synthetic demonstration data, use a scope that is explicitly configured even though no cloud connection will be made.

Verify API health in a second PowerShell window:

```powershell
Invoke-RestMethod -Uri http://127.0.0.1:8000/health
```

Expected response:

```text
status  service
------  -------
ok      tircloud
```

The OpenAPI page is available at `http://127.0.0.1:8000/docs`. API routes require an `X-API-Key` header.

### Start frontend locally

In another PowerShell window:

```powershell
Set-Location C:\Users\ADMIN\Documents\TIRcloud
$env:PATH = 'C:\Program Files\nodejs;' + $env:PATH
npm run dev --prefix frontend -- --host 127.0.0.1
```

Open `http://127.0.0.1:5173`. Enter the assessor API key in the dashboard's API-key field. Use the actual host/port shown by Vite if it selects another port.

Database tables are created by the API at startup. The local default is `tircloud_dev.db` in the working directory; configure `DATABASE_URL` before starting the API if a different local database is required. This snapshot does not provide a complete operator-managed migration workflow.

## 5. Users, API keys, and scope configuration

API keys map to three coarse roles:

| Role | Intended use |
|---|---|
| `admin` | Approve/revoke engagements and perform administrative review |
| `assessor` | Register engagements, run assessments, and review results |
| `viewer` | Read-only API access; write requests are rejected |

Keys are configured through `TIRCLOUD_API_KEYS` as comma-separated `key:role` pairs. In a restricted environment, no default development keys are provided. Rotate keys by replacing the configured value through the organization's approved secret-management process and restarting the API. Do not send keys in chat, tickets, screenshots, source code, or URLs.

`TIRCLOUD_ALLOWED_SCOPES` is a comma-separated allowlist of `provider:scope-id` pairs. Example:

```text
aws:123456789012,azure:00000000-0000-0000-0000-000000000000,gcp:sample-project,kubernetes:prod-cluster
```

In production/restricted environments, missing API keys or an empty/invalid scope allowlist causes the API to fail closed. `READ_ONLY_MODE=true` is required for live orchestration. The scope allowlist is an application control, not a substitute for written client authorization or cloud-side least privilege.

There is no UI for creating cloud connection profiles. The live form creates a request profile for that run. AWS uses the server's SDK credential chain or the configured role assumption; Azure uses the SDK credential chain; GCP uses Application Default Credentials or configured service-account impersonation; Kubernetes uses the configured kube context. In production, do not send Azure client secrets or kubeconfig paths in a request. Configure credentials on the server under administrator control.

There is no module selector: the registered evaluators run against the records returned by the selected connector or supplied snapshot. Preflight probes are a connectivity/permission smoke test, not a complete permission matrix. Current probes include AWS caller identity plus limited IAM/S3/EC2/CloudTrail reads; Azure token acquisition and a resource-group read; GCP credential refresh and project read; and Kubernetes version, pod, namespace, role, and cluster-role reads. Discovery may call additional provider APIs, so a cloud administrator must review the permissions required by the actual connector before a live run. Do not solve a denied probe by granting broad administrator access.

## 6. Register and approve an engagement

Only an authorization **reference** is stored. Do not upload or paste the NDA, contract, access key, or full signed authorization. Assessors/admins can create an engagement; only an admin can approve or revoke it.

Set API keys in the current PowerShell session without putting them into the command text:

```powershell
$assessorKey = Read-Host 'Assessor API key' -AsSecureString
$adminKey = Read-Host 'Administrator API key' -AsSecureString
$env:TIRCLOUD_ASSESSOR_API_KEY = [System.Net.NetworkCredential]::new('', $assessorKey).Password
$env:TIRCLOUD_ADMIN_API_KEY = [System.Net.NetworkCredential]::new('', $adminKey).Password
Remove-Variable assessorKey, adminKey
```

Build an illustrative engagement request. Replace every placeholder with supervisor-approved information before use:

```powershell
$now = [DateTimeOffset]::UtcNow
$engagementBody = @{
  engagement_id = 'eng-client-ticket-001'
  client_name = 'CLIENT NAME'
  provider = 'aws'
  scope_id = '123456789012'
  authorized_regions = @('us-east-1', 'global')
  included_resource_types = @('s3_bucket', 'security_group', 'iam_role')
  excluded_resource_types = @()
  assessment_mode = 'PASSIVE'
  test_window_start = $now.AddMinutes(-5).ToString('o')
  test_window_end = $now.AddHours(2).ToString('o')
  authorization_reference = 'CLIENT-TICKET-OR-SOW-REFERENCE'
  authorization_valid_until = $now.AddHours(2).ToString('o')
  authorized_by = 'CLIENT AUTHORIZER NAME'
  assessor = 'ASSESSOR NAME'
  emergency_contact = 'CLIENT EMERGENCY CONTACT'
}
$engagementJson = $engagementBody | ConvertTo-Json -Depth 8
$headers = @{ 'X-API-Key' = $env:TIRCLOUD_ASSESSOR_API_KEY }
$engagement = Invoke-RestMethod `
  -Uri 'http://127.0.0.1:8000/api/v1/assessments/engagements' `
  -Method Post -Headers $headers -ContentType 'application/json' -Body $engagementJson
$engagement | Select-Object engagement_id, status, provider, scope_id, test_window_start, test_window_end
```

New engagements have `PENDING` status and cannot authorize a live run. An administrator reviews the client authorization reference and scope out-of-band, then approves:

```powershell
$adminHeaders = @{ 'X-API-Key' = $env:TIRCLOUD_ADMIN_API_KEY }
Invoke-RestMethod `
  -Uri 'http://127.0.0.1:8000/api/v1/assessments/engagements/eng-client-ticket-001/approve' `
  -Method Post -Headers $adminHeaders
```

The admin must independently verify the client authorization, exact cloud scope, included/excluded types, regions, dates, and emergency contact. Approval is not a legal review of the document and does not authorize actions outside the record. To revoke before/while an engagement is active:

```powershell
Invoke-RestMethod `
  -Uri 'http://127.0.0.1:8000/api/v1/assessments/engagements/eng-client-ticket-001/revoke' `
  -Method Post -Headers $adminHeaders
```

An expired, pending, revoked, out-of-window, or mismatched engagement is rejected. Successful live runs are stored with an engagement link. The frontend currently has an engagement ID field but does not have an engagement administration screen; use the API workflow above.

## 7. Run an authorized passive assessment

### Pre-run checks

Before pressing **Run Live Orchestration**:

1. Confirm with the authorized supervisor that the engagement is `APPROVED` and the current time falls inside its test window.
2. Confirm `ENV`, `READ_ONLY_MODE`, API keys, and `TIRCLOUD_ALLOWED_SCOPES` are correct on the API host.
3. Confirm the selected provider and exact scope ID match both the engagement and allowlist.
4. Confirm the profile region is listed in the engagement when the provider profile has a region.
5. Confirm the signed authorization covers the collector's full read-only metadata access as described in [Section 1](#1-read-this-before-operating).
6. Confirm the cloud identity is least-privileged and credentials are available only on the API host for production.
7. Notify the client contact according to the agreed operational procedure. Keep the emergency contact reachable.

### Dashboard steps

1. Open `http://127.0.0.1:5173`.
2. Enter an assessor API key.
3. Under **Live Read-Only Assessment Orchestration**, choose the provider.
4. Enter a profile name, the exact approved scope ID, and the approved engagement ID.
5. For AWS/Azure, enter only the region listed in the engagement. For Azure, do not enter a production client secret into the browser.
6. For Kubernetes, use the API workflow and set `profile.kube_context` equal to the authorized cluster scope. The current dashboard does not expose a kube-context field.
7. Select **Run Live Orchestration** once. Do not retry repeatedly after authentication or throttling errors; coordinate with the cloud administrator.
8. Record the returned run ID and review the warnings and coverage before interpreting findings.

### API example for a live request

This example shows request shape only; it performs a live read against the specified cloud scope. Use it only after the pre-run checks and approval above:

```powershell
$liveBody = @{
  engagement_id = 'eng-client-ticket-001'
  profile = @{
    profile_id = 'client-aws-readonly'
    provider = 'aws'
    scope_id = '123456789012'
    read_only = $true
    aws_region = 'us-east-1'
  }
} | ConvertTo-Json -Depth 8
$assessorHeaders = @{ 'X-API-Key' = $env:TIRCLOUD_ASSESSOR_API_KEY }
$run = Invoke-RestMethod `
  -Uri 'http://127.0.0.1:8000/api/v1/assessments/orchestrate' `
  -Method Post -Headers $assessorHeaders -ContentType 'application/json' -Body $liveBody
$run | Select-Object run_id, provider, scope_id, status, coverage_percentage
```

The profile fields differ by provider. AWS supports `aws_region`, optional `aws_role_arn` and `aws_external_id`. Azure supports tenant/client fields for development credential flows and a region; production credentials must be server-side. GCP supports `gcp_impersonate_service_account` and `gcp_scopes`. Kubernetes supports `kube_context`, `kube_namespace`, and `kubeconfig_path` in development; production paths must not be sent in a request.

### What preflight coverage means

Preflight performs a small number of provider-specific connectivity/read-permission probes. The returned coverage percentage is based on those probes, not the percentage of all cloud resources, all regions, all rules, or all compliance controls assessed. A successful preflight is not proof that every module has sufficient permissions. Review `warnings`, `NOT_ASSESSED` results, and the specific connector's implemented resource list.

## 8. Safe offline demonstration with synthetic data

Use this workflow for training when no authorized cloud connection is available. It submits a **synthetic resource snapshot** to the assessment engine; it does not connect to AWS or prove that any real bucket is public.

```powershell
$demoBody = @{
  run_id = 'manual-demo-aws-001'
  provider = 'aws'
  scope_id = '123456789012'
  granted_permissions = @('storage:read', 'iam:read', 'network:read', 'k8s:pods:read', 'k8s:rbac:read')
  coverage_percentage = 100
  resources = @(
    @{
      provider = 'aws'
      scope_id = '123456789012'
      resource_type = 's3_bucket'
      resource_id = 'arn:aws:s3:::example-training-bucket'
      region = 'us-east-1'
      attributes = @{
        public_access = $true
        block_public_access = $false
      }
    }
  )
} | ConvertTo-Json -Depth 10
$headers = @{ 'X-API-Key' = $env:TIRCLOUD_ASSESSOR_API_KEY }
$demoRun = Invoke-RestMethod `
  -Uri 'http://127.0.0.1:8000/api/v1/assessments/runs' `
  -Method Post -Headers $headers -ContentType 'application/json' -Body $demoBody
$demoRun | Select-Object run_id, provider, scope_id, status
```

Expected: a completed synthetic run containing a storage configuration finding with `CONFIGURATION_BASED` validation status. The sample `coverage_percentage` is supplied by the caller and is not an observed cloud coverage measure. In the dashboard, enter `manual-demo-aws-001` and select **Load Assessment**.

The same endpoint can evaluate other resource records, but this is not a live scan or evidence of provider access. Do not upload real client evidence through this demo workflow unless the data-handling design and client agreement explicitly permit it.

## 9. Review findings, inventory, and reports

### Dashboard review

1. Load a run by its run ID.
2. Review overall posture, severity chart, active/resolved/suppressed findings, and compliance control table.
3. Use severity/status/lifecycle/rule filters and text search to narrow the displayed findings.
4. Select **Load Asset Inventory** to page through resources. Inventory shows resource metadata and finding IDs/counts, not an attestation that an asset is safe.
5. Review run warnings and coverage before reporting conclusions.

### Status and severity interpretation

| Value | Meaning in this application |
|---|---|
| `PASS` | The implemented rule did not detect its configured condition in the supplied/collected data. It does not prove that the resource is secure. |
| `FAIL` | The implemented configuration rule detected its condition. It does not prove exploitability or external reachability. |
| `WARNING` | The rule indicates a concern or limited/conditional result; review its evidence and rule logic. |
| `NOT_APPLICABLE` | The rule does not apply to the supplied resource/context. |
| `NOT_ASSESSED` | Required data or a read permission was unavailable. Treat as a coverage gap, not a pass. |
| HTTP/API error | The operation did not complete successfully. It is not a finding status; preserve the error code and ask the administrator to investigate. |

Severity values are `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, and `INFORMATIONAL`. Severity is a prioritization label from the rule; the dashboard does not calculate business-specific impact or prove likelihood. `CONFIGURATION_BASED` is the current validation level for automated posture rules. `REACHABILITY_CONFIRMED`, `POTENTIAL_VULNERABILITY`, and `VALIDATED_VULNERABILITY` are model values, not capabilities currently produced by the live assessment workflow.

`NO_FINDINGS_REPORTED` in inventory means only that this run associated no active findings with that resource. It is not a security pass. A high `confidence` label is not a substitute for independent validation.

### Download reports

The run export endpoint supports `json`, `csv`, `xlsx`, and `pdf`:

```powershell
$runId = 'manual-demo-aws-001'
$headers = @{ 'X-API-Key' = $env:TIRCLOUD_ASSESSOR_API_KEY }
Invoke-WebRequest `
  -Uri "http://127.0.0.1:8000/api/v1/assessments/runs/$runId/export?format=pdf" `
  -Headers $headers -OutFile "$HOME\Downloads\$runId.pdf"
```

Replace `pdf` with `json`, `csv`, or `xlsx`. Reports are generated on the API host under its operating-system temporary directory (`%TEMP%\tircloud_exports` on Windows) and returned as a download; the service does not provide an evidence-retention or report-archive guarantee. Save approved deliverables in the client's authorized evidence repository. Review and redact each export before sharing; automated key-name redaction is not a guarantee that every sensitive value has been removed. CSV formula-like values are escaped.

## 10. Compare runs and check quarterly due status

### Compare two runs

Runs can be compared only when both belong to the same provider and scope:

```powershell
$headers = @{ 'X-API-Key' = $env:TIRCLOUD_ASSESSOR_API_KEY }
$comparison = Invoke-RestMethod `
  -Uri 'http://127.0.0.1:8000/api/v1/assessments/runs/compare?baseline_run_id=RUN-OLDER&target_run_id=RUN-NEWER' `
  -Headers $headers
$comparison.asset_change_counts
$comparison.severity_delta
```

The comparison reports new, resolved, and recurring findings plus added, removed, and changed resource metadata. Changed attribute names are returned without attribute values. Verify that both runs used comparable permissions and collection settings before interpreting deltas.

### Quarterly due status

The current quarter endpoint is a **status calculator**, not an execution scheduler:

```powershell
$headers = @{ 'X-API-Key' = $env:TIRCLOUD_ASSESSOR_API_KEY }
Invoke-RestMethod `
  -Uri 'http://127.0.0.1:8000/api/v1/assessments/schedules/quarterly?provider=aws&scope_id=123456789012&grace_days=7' `
  -Headers $headers
```

If `is_due` is true, the supervisor must schedule and authorize a new assessment through the organization's approved process. TIRcloud does not automatically launch quarterly runs or send alerts in this snapshot.

## 11. Exceptions and their limitations

The dashboard/API can record an exception with a fingerprint, reason, approver name, scope, and optional expiry. A recorded exception may suppress a matching finding in later evaluations. It is not a substitute for the client's risk acceptance process.

**Important authorization limitation:** The current exception-create route accepts an `approved_by` value supplied by the caller and does not require a separate administrator approval role. Do not use this feature as proof of formal risk acceptance until the organization has added an independent approval control. Follow the client's written exception process and retain the approval in the authorized system of record. Revoke stale entries and confirm their scope/expiry.

## 12. Manual review when a feature is not implemented

The following procedures are for safe **configuration/document review**, not instructions to exploit or probe cloud systems. They require a trained assessor, named supervisor, written client authorization, an approved test window, and a client-controlled evidence repository. They do not turn an unimplemented feature into a TIRcloud capability.

1. **Check the capability table first.** If the desired test is not listed as implemented, do not represent it as automated or validated by TIRcloud.
2. **Get a separate written work item.** The supervisor and client must specify the exact account/project/subscription/cluster and resource boundary, permitted data, time window, permitted methods, prohibited actions, stop conditions, and contacts. NDA presence alone is not a technical scope definition.
3. **Use a trained, individually named assessor.** Have a second authorized reviewer confirm scope and safety conditions before work begins.
4. **Prefer provider-native read-only configuration views and official control references.** Review only the configuration objects explicitly authorized. Do not download customer content, enumerate unrelated resources, or expand permissions to overcome a denied read.
5. **Do not perform active probing, exploitation, credential testing, privilege escalation, persistence, data modification, or destructive validation under this manual.** These activities are not implemented in TIRcloud and require a separate approved organizational procedure and risk review.
6. **Keep evidence minimal.** Record the control/reference, timestamp, authorized resource identifier, observed configuration fields, assessor, reviewer, and redaction performed. Do not capture secret values or personal data.
7. **Record the result outside TIRcloud as manual verification.** State the method and limitations. Do not change TIRcloud's validation status to imply a test it did not perform; the current UI does not provide a manual-evidence workflow.
8. **Escalate access errors or scope mismatch.** Stop; do not try a different identity, region, account, endpoint, or technique without updated written approval.
9. **Close the activity.** Notify the supervisor, store the report in the approved repository, remove temporary copies using the organization's retention policy, and confirm any needed client follow-up.

Use this process for presently unimplemented requests such as IAM attack-path graphs, privilege-escalation analysis, external reachability confirmation, cloud-hosted application/API tests, container image CVE/SBOM scanning, full benchmark assessment, and alert-driven continuous monitoring. These are **planned/manual-review items**, not delivered TIRcloud functions.

## 13. Troubleshooting

| Symptom | Likely cause | Safe next action |
|---|---|---|
| `python` or `pip` is not recognized | Python is not installed or PATH is not refreshed | Use the Python launcher (`py -3.12`) or the explicit `.\.venv\Scripts\python.exe` path; ask IT before changing system PATH. |
| Venv activation is blocked | PowerShell execution policy | Use the venv interpreter directly as shown in Section 3; do not weaken a machine-wide policy. |
| `ModuleNotFoundError` | Dependencies were installed into another interpreter | Activate the project venv and run `python -m pip install -r backend\requirements.txt -r backend\requirements-dev.txt`. |
| Frontend cannot find `node` | Node.js is not installed or PATH is stale | Confirm the approved Node LTS install and add its install directory to the current PowerShell session PATH. |
| Frontend proxy/API request fails | API is stopped, wrong port, or proxy target differs | Check `/health`, API terminal output, and `API_PROXY_TARGET`; do not expose the API port publicly to troubleshoot. |
| `401` / missing or invalid API key | Header missing or key not configured | Ask the administrator to verify `TIRCLOUD_API_KEYS`; enter the matching environment's key in the UI. Never paste the key into a ticket. |
| `403` scope/engagement denial | Scope mismatch, pending/revoked/expired engagement, region mismatch, or out-of-window request | Stop and ask the supervisor/admin to compare the approved record, API allowlist, and request. Do not broaden them yourself. |
| `503` approved scopes not configured | Restricted environment lacks `TIRCLOUD_ALLOWED_SCOPES` or read-only mode | Administrator configures the explicit allowlist and `READ_ONLY_MODE=true`, then restarts the API. |
| AWS account mismatch | Credential chain or assumed role resolves to a different account | Stop. Have the AWS administrator verify the identity and role trust out-of-band; do not rerun with broader credentials. |
| Azure/GCP/Kubernetes authentication or permission warning | Token, provider role, context, or read permission is unavailable | Preserve the error/warning and have the provider administrator verify the exact identity and read-only access. Do not grant administrator permissions as a shortcut. |
| `NOT_ASSESSED` result | Required probe/data was unavailable | Treat as incomplete. Record the missing permission/data and arrange an authorized review; do not interpret as pass. |
| Incomplete or zero-resource inventory | Collector coverage, API permissions, provider API failure, or truly empty scope | Review warnings and preflight probes. Confirm the right provider/scope with the owner before retrying. |
| `409` duplicate run or engagement ID | Identifier already exists | Choose a new unique ID or inspect the existing record. Do not delete records to force a rerun. |
| Export fails | Run missing, API error, permissions, or temp storage problem | Verify the run can be loaded; retry once. Ask the administrator to inspect API logs and temp-folder capacity. |
| Docker Compose service fails | Docker engine stopped, port conflict, or missing environment settings | Check Docker Desktop and compose output; verify API keys/scopes are set. Do not use `down -v` because it removes database volumes. |
| Cloud API throttling/network error | Provider quota or connectivity issue | Stop repeated retries; notify the supervisor and cloud administrator to coordinate a later permitted run. |

Application authentication and engagement audit messages are written through the API process logger (typically container/stdout logs). This snapshot does not provide comprehensive cloud-API audit capture, durable audit storage, or a full activity report. Follow the host/container log-retention policy and do not assume logs alone are complete evidence.

## 14. Shutdown, evidence handling, and handover

1. Stop local API/frontend processes with `Ctrl+C` in their respective terminals.
2. For Compose, use `docker compose -f infra\docker\docker-compose.yml down`. Do not add `-v` unless an administrator has approved permanent removal of the local test database.
3. Save only approved reports/evidence to the client repository. The API export directory is temporary and should not be treated as a durable record.
4. Keep credentials, authorization documents, secrets, and unredacted evidence out of the source tree and screenshots.
5. Record run IDs, engagement IDs, status/warnings, coverage limits, report paths, reviewer, and handover date in the client's tracking system.
6. Revoke the engagement when the authorized work is complete or the client requests a stop.

### Screenshots and acceptance testing

No screenshots of a live client assessment are included in this draft. Do not use fabricated screenshots or expose customer identifiers. Before release, an independent assessor should capture screenshots from an approved synthetic/test environment, mask keys and identifiers, verify every documented workflow, and record any mismatches. Live cloud provider demonstrations and the formal non-developer user acceptance test remain pending.

## Appendix A. API quick reference

All routes below are under `/api/v1/assessments` and require `X-API-Key`:

| Operation | Method and path |
|---|---|
| Health | `GET /health` (outside assessment prefix) |
| Create engagement | `POST /engagements` |
| Read engagement | `GET /engagements/{engagement_id}` |
| Approve engagement (admin) | `POST /engagements/{engagement_id}/approve` |
| Revoke engagement (admin) | `POST /engagements/{engagement_id}/revoke` |
| Live passive orchestration | `POST /orchestrate` |
| Evaluate supplied resource snapshot | `POST /runs` |
| Evaluate a batch of supplied snapshots | `POST /batch` |
| Submit/check in-memory evaluation job | `POST /jobs`, `GET /jobs/{job_id}` |
| List runs | `GET /runs` |
| Get a run | `GET /runs/{run_id}` |
| Run summary | `GET /runs/{run_id}/summary` |
| Run asset inventory | `GET /runs/{run_id}/assets` |
| Compare runs | `GET /runs/compare?baseline_run_id=...&target_run_id=...` |
| Export run | `GET /runs/{run_id}/export?format=json\|csv\|xlsx\|pdf` |
| Quarterly due status | `GET /schedules/quarterly?provider=...&scope_id=...` |
| List/create/revoke exceptions | `GET /exceptions`, `POST /exceptions`, `DELETE /exceptions/{exception_id}` |

The snapshot, batch, and job operations evaluate caller-supplied resource data; they are not cloud discovery commands.

## Appendix B. Training and competency checklist

Before operating without direct developer assistance, the analyst should be able to:

- [ ] Explain the difference between synthetic snapshot evaluation and live provider collection.
- [ ] Confirm the API key role, scope allowlist, read-only setting, engagement status, and time window.
- [ ] Explain why account-level authorization may be insufficient for a narrower resource/region scope in this snapshot.
- [ ] Identify which connector resources and rules are actually implemented.
- [ ] Recognize that configuration-based findings do not prove external reachability or exploitability.
- [ ] Identify `NOT_ASSESSED`, warnings, and incomplete coverage without calling them passes.
- [ ] Export and review a report, redact sensitive data, and place it in the approved repository.
- [ ] Compare two runs from the same authorized scope and interpret changed-field names carefully.
- [ ] Explain that quarterly status is not an automatic scheduler and that manual exceptions are not independently approved by the application.
- [ ] Stop and escalate when authorization, scope, identity, or a requested capability is missing.

**Completion requirement:** An independent assessor and supervisor must complete the acceptance test in the requirements document using a synthetic environment first, then an explicitly authorized test account if available. Record results and update this manual before declaring it release-ready.
