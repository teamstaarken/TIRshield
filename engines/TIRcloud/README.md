# TIRcloud - Cloud & IAM Posture Assessment Platform

Starter workspace initialized at `C:\Users\ADMIN\Documents\TIRcloud`.

The operator guide for the current development snapshot is in [docs/TIRcloud_Operator_Manual.md](docs/TIRcloud_Operator_Manual.md). It documents verified features and explicitly marks unimplemented or not-live-tested capabilities.

## Quick Start (PowerShell)
1. Create and activate virtual environment:
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
2. Install dependencies:
   pip install -r backend\requirements.txt -r backend\requirements-dev.txt
3. Run health check test:
   pytest backend\tests

## Run with Docker Compose
Configure production API keys and authorized scopes before starting the API:

1. Copy `.env.example` to `.env`.
2. Set `TIRCLOUD_API_KEYS` to comma-separated `key:role` entries, for example `your-admin-key:admin,your-assessor-key:assessor,your-viewer-key:viewer`.
3. Set `TIRCLOUD_ALLOWED_SCOPES` to comma-separated provider/scope pairs, for example `aws:123456789012,azure:subscription-id,gcp:project-id,kubernetes:cluster-name`. Include only scopes with explicit assessment authorization.

The Compose API fails closed when API keys or authorized scopes are not configured. Live orchestration also requires `READ_ONLY_MODE=true`.
In production, configure cloud credentials on the server rather than sending Azure client secrets or kubeconfig paths in API requests. Kubernetes context names must exactly match their authorized scope IDs.

## Engagement authorization

Register client authorization metadata with `POST /api/v1/assessments/engagements`; only an authorization reference is stored, not the NDA or signed document. Assessors can create pending engagements, while administrators approve or revoke them through the corresponding `/approve` and `/revoke` endpoints. Live orchestration in restricted/production environments requires an approved engagement ID, a current authorization window, an exact provider/scope match, and authorization for any region specified by the profile. Discovered resources outside the recorded region or resource-type limits are rejected before results are persisted, and successful runs are linked to the engagement. Live checks remain passive and read-only; this workflow does not authorize active probing or exploitation.

```powershell
Copy-Item .env.example .env
# Edit .env and populate the required values above.
docker compose -f infra\docker\docker-compose.yml up --build
```

Open the frontend at `http://localhost:5173`. The frontend proxies API requests to the Compose API service.
Assessment reports are available in JSON, CSV, Excel, and PDF formats.
Historical run comparisons also report added, removed, and changed resource metadata without
including prior or current attribute values.

## Assessment validation boundaries

Current provider checks evaluate read-only configuration and report findings with
`CONFIGURATION_BASED` validation status. This status does not establish external network
reachability or prove exploitability. TIRcloud does not perform active probing or exploitation;
validate findings through separately authorized procedures before treating them as confirmed
vulnerabilities. Checks blocked by permissions or missing data are reported as `NOT_ASSESSED`.
