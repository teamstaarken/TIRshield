import React, { useState } from "react";

interface FindingItem {
  finding_id: string;
  rule_id: string;
  severity: string;
  status: string;
  resource_id: string;
  title: string;
  confidence: string;
  risk_explanation: string;
  validation_status: string;
  remediation: string;
  evidence?: Record<string, unknown>;
}

interface TrackedFinding {
  fingerprint: string;
  lifecycle_state: string;
  finding: FindingItem;
}

interface ControlResult {
  framework: string;
  framework_version: string;
  control_id: string;
  control_title: string;
  status: string;
  mapped_rules?: string[];
}

interface AssessmentRun {
  run_id: string;
  provider: string;
  scope_id: string;
  coverage_percentage: number;
  lifecycle_counts: Record<string, number>;
  active_findings: TrackedFinding[];
  compliance_results: ControlResult[];
}

interface PostureSummary {
  overall_posture: string;
  severity_counts: Record<string, number>;
}

interface ExceptionItem {
  exception_id: string;
  fingerprint: string;
  provider: string;
  scope_id: string;
  reason: string;
  approved_by: string;
  expires_at?: string | null;
}

interface RunSummaryItem {
  run_id: string;
  provider: string;
  scope_id: string;
  status: string;
  coverage_percentage: number;
  started_at: string;
  completed_at: string;
}

interface ScopeBatchResult {
  provider: string;
  scope_id: string;
  run_id: string;
  status: string;
  active_findings_count: number;
  error?: string | null;
}

interface BatchRunSummary {
  batch_id: string;
  total_scopes: number;
  completed_scopes: number;
  failed_scopes: number;
  total_active_findings: number;
  results: ScopeBatchResult[];
}

interface ComparisonReport {
  baseline_run_id: string;
  target_run_id: string;
  newly_introduced: TrackedFinding[];
  resolved_since_baseline: TrackedFinding[];
  recurring_findings: TrackedFinding[];
  severity_delta: Record<string, number>;
  asset_changes: AssetChange[];
  asset_change_counts: Record<string, number>;
}

interface AssetChange {
  change_type: "ADDED" | "REMOVED" | "CHANGED";
  resource_id: string;
  resource_type: string;
  region: string | null;
  changed_fields: string[];
}

interface AssetInventoryItem {
  resource_id: string;
  resource_type: string;
  region: string | null;
  last_assessed_at: string;
  finding_ids: string[];
  active_finding_count: number;
  assessment_state: "FINDINGS_REPORTED" | "NO_FINDINGS_REPORTED";
}

interface AssetInventoryResponse {
  run_id: string;
  provider: string;
  scope_id: string;
  total_assets: number;
  limit: number;
  offset: number;
  assets: AssetInventoryItem[];
}

interface QuarterlyStatus {
  provider: string;
  scope_id: string;
  current_quarter: string;
  next_scheduled_at: string;
  last_run_id: string | null;
  is_due: boolean;
  days_until_due: number;
}

const DEFAULT_BATCH_MANIFEST = JSON.stringify(
  [
    {
      run_id: "run-batch-aws-prod",
      provider: "aws",
      scope_id: "111122223333",
      granted_permissions: ["storage:read", "network:read", "iam:read"],
      coverage_percentage: 100,
      resources: [
        {
          provider: "aws",
          scope_id: "111122223333",
          resource_type: "s3_bucket",
          resource_id: "arn:aws:s3:::batch-public-bucket",
          attributes: { public_access: true, block_public_access: false }
        }
      ]
    },
    {
      run_id: "run-batch-gcp-prod",
      provider: "gcp",
      scope_id: "proj-tircloud-prod",
      granted_permissions: ["iam:read"],
      coverage_percentage: 100,
      resources: []
    }
  ],
  null,
  2
);

export default function App() {
  const [apiKey, setApiKey] = useState("tir-assessor-dev-key");
  const [runId, setRunId] = useState("run-demo-2026");
  const [severityFilter, setSeverityFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [lifecycleFilter, setLifecycleFilter] = useState("");
  const [ruleFilter, setRuleFilter] = useState("");
  const [searchQuery, setSearchQuery] = useState("");

  // Compliance rollup filter state
  const [frameworkFilter, setFrameworkFilter] = useState("");
  const [complianceStatusFilter, setComplianceStatusFilter] = useState("");
  const [complianceSearch, setComplianceSearch] = useState("");

  const [runData, setRunData] = useState<AssessmentRun | null>(null);
  const [assetInventory, setAssetInventory] = useState<AssetInventoryResponse | null>(null);
  const [assetInventoryLoading, setAssetInventoryLoading] = useState(false);
  const [severityCounts, setSeverityCounts] = useState<Record<string, number>>({});
  const [overallPosture, setOverallPosture] = useState("");
  const [runHistory, setRunHistory] = useState<RunSummaryItem[]>([]);
  const [exceptionsList, setExceptionsList] = useState<ExceptionItem[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  // Live orchestration form state
  const [orchProvider, setOrchProvider] = useState<"aws" | "azure" | "gcp" | "kubernetes">("aws");
  const [orchProfileId, setOrchProfileId] = useState("profile-aws-prod");
  const [orchScopeId, setOrchScopeId] = useState("111122223333");
  const [orchEngagementId, setOrchEngagementId] = useState("");
  const [orchRegion, setOrchRegion] = useState("us-east-1");
  const [orchAzureTenant, setOrchAzureTenant] = useState("");
  const [orchAzureClientId, setOrchAzureClientId] = useState("");
  const [orchAzureClientSecret, setOrchAzureClientSecret] = useState("");
  const [orchGcpCredentialsPath, setOrchGcpCredentialsPath] = useState("");
  const [orchKubeconfigPath, setOrchKubeconfigPath] = useState("");
  const [orchRunning, setOrchRunning] = useState(false);

  // Multi-scope batch runner state
  const [batchIdInput, setBatchIdInput] = useState("");
  const [batchTargetsJson, setBatchTargetsJson] = useState(DEFAULT_BATCH_MANIFEST);
  const [batchSummary, setBatchSummary] = useState<BatchRunSummary | null>(null);
  const [batchRunning, setBatchRunning] = useState(false);

  // Exception approval form state
  const [excFingerprint, setExcFingerprint] = useState("");
  const [excReason, setExcReason] = useState("");
  const [excApprovedBy, setExcApprovedBy] = useState("security-lead@staarken.example");
  const [excValidDays, setExcValidDays] = useState("90");
  const [excMessage, setExcMessage] = useState<string | null>(null);
  const [excSubmitting, setExcSubmitting] = useState(false);

  // Run comparison & quarterly schedule state
  const [baselineRunId, setBaselineRunId] = useState("run-q1");
  const [targetRunId, setTargetRunId] = useState("run-q2");
  const [comparison, setComparison] = useState<ComparisonReport | null>(null);

  const [schedProvider, setSchedProvider] = useState("aws");
  const [schedScopeId, setSchedScopeId] = useState("111122223333");
  const [quarterlyStatus, setQuarterlyStatus] = useState<QuarterlyStatus | null>(null);

  async function loadExceptions(provider?: string, scopeId?: string) {
    try {
      const params = new URLSearchParams();
      if (provider && provider.trim()) params.set("provider", provider.trim());
      if (scopeId && scopeId.trim()) params.set("scope_id", scopeId.trim());
      const qs = params.toString();
      const res = await fetch(`/api/v1/assessments/exceptions${qs ? `?${qs}` : ""}`, {
        headers: { "X-API-Key": apiKey }
      });
      if (!res.ok) return;
      setExceptionsList(await res.json());
    } catch {
      // Ignore transient refresh errors
    }
  }

  async function revokeException(exceptionId: string) {
    setError(null);
    setExcMessage(null);
    try {
      const res = await fetch(
        `/api/v1/assessments/exceptions/${encodeURIComponent(exceptionId)}`,
        {
          method: "DELETE",
          headers: { "X-API-Key": apiKey }
        }
      );
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error(body.detail || `HTTP ${res.status}`);
      }
      setExcMessage(`Revoked exception ${exceptionId}.`);
      await loadExceptions(runData?.provider, runData?.scope_id);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to revoke exception");
    }
  }

  async function loadRunHistory() {
    setError(null);
    try {
      const res = await fetch("/api/v1/assessments/runs?limit=20", {
        headers: { "X-API-Key": apiKey }
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(body.detail || `HTTP ${res.status}`);
      }
      setRunHistory(body);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to load run history");
    }
  }

  async function loadRun(
    targetId?: string,
    overrideFilters?: {
      severity?: string;
      status?: string;
      lifecycle?: string;
      rule?: string;
      q?: string;
    }
  ) {
    const resolvedId = (targetId ?? runId).trim();
    if (!resolvedId) return;
    if (targetId) {
      setRunId(targetId);
    }
    setLoading(true);
    setError(null);
    setExcMessage(null);
    try {
      const sev = overrideFilters ? overrideFilters.severity ?? "" : severityFilter;
      const st = overrideFilters ? overrideFilters.status ?? "" : statusFilter;
      const lc = overrideFilters ? overrideFilters.lifecycle ?? "" : lifecycleFilter;
      const rl = overrideFilters ? overrideFilters.rule ?? "" : ruleFilter;
      const kw = overrideFilters ? overrideFilters.q ?? "" : searchQuery;

      const params = new URLSearchParams();
      if (sev) params.set("severity", sev);
      if (st) params.set("status", st);
      if (lc) params.set("lifecycle_state", lc);
      if (rl.trim()) params.set("rule_id", rl.trim());
      if (kw.trim()) params.set("q", kw.trim());

      const qs = params.toString();
      const url = `/api/v1/assessments/runs/${encodeURIComponent(resolvedId)}${qs ? `?${qs}` : ""}`;
      const summaryUrl = `/api/v1/assessments/runs/${encodeURIComponent(resolvedId)}/summary`;

      const headers = { "X-API-Key": apiKey };
      const [res, summaryRes] = await Promise.all([
        fetch(url, { headers }),
        fetch(summaryUrl, { headers })
      ]);
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error(body.detail || `HTTP ${res.status}`);
      }
      if (!summaryRes.ok) {
        const body = await summaryRes.json().catch(() => ({}));
        throw new Error(body.detail || `HTTP ${summaryRes.status}`);
      }
      const loaded: AssessmentRun = await res.json();
      const summary: PostureSummary = await summaryRes.json();
      setRunData(loaded);
      setAssetInventory(null);
      setSeverityCounts(summary.severity_counts);
      setOverallPosture(summary.overall_posture);
      setFrameworkFilter("");
      setComplianceStatusFilter("");
      setComplianceSearch("");
      await loadExceptions(loaded.provider, loaded.scope_id);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to load run");
      setRunData(null);
      setAssetInventory(null);
      setSeverityCounts({});
      setOverallPosture("");
    } finally {
      setLoading(false);
    }
  }

  async function loadAssetInventory(offset = 0) {
    if (!runData) return;
    setAssetInventoryLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams({ limit: "100", offset: String(offset) });
      const response = await fetch(
        `/api/v1/assessments/runs/${encodeURIComponent(runData.run_id)}/assets?${params}`,
        { headers: { "X-API-Key": apiKey } }
      );
      const body = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(body.detail || `HTTP ${response.status}`);
      }
      setAssetInventory(body);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to load asset inventory");
      setAssetInventory(null);
    } finally {
      setAssetInventoryLoading(false);
    }
  }

  function resetFilters() {
    setSeverityFilter("");
    setStatusFilter("");
    setLifecycleFilter("");
    setRuleFilter("");
    setSearchQuery("");
    void loadRun(undefined, { severity: "", status: "", lifecycle: "", rule: "", q: "" });
  }

  async function triggerOrchestration(e: React.FormEvent) {
    e.preventDefault();
    setOrchRunning(true);
    setError(null);
    setExcMessage(null);
    try {
      const profilePayload: Record<string, unknown> = {
        profile_id: orchProfileId.trim() || `profile-${orchProvider}`,
        provider: orchProvider,
        scope_id: orchScopeId.trim(),
        read_only: true
      };
      if (orchProvider === "aws") {
        profilePayload.aws_region = orchRegion.trim() || "us-east-1";
      } else if (orchProvider === "azure") {
        profilePayload.azure_region = orchRegion.trim() || "eastus";
        if (orchAzureTenant.trim()) profilePayload.azure_tenant_id = orchAzureTenant.trim();
        if (orchAzureClientId.trim()) profilePayload.azure_client_id = orchAzureClientId.trim();
        if (orchAzureClientSecret.trim()) profilePayload.azure_client_secret = orchAzureClientSecret.trim();
      } else if (orchProvider === "gcp") {
        if (orchGcpCredentialsPath.trim()) profilePayload.gcp_credentials_path = orchGcpCredentialsPath.trim();
      } else if (orchProvider === "kubernetes") {
        if (orchKubeconfigPath.trim()) profilePayload.kubeconfig_path = orchKubeconfigPath.trim();
      }

      const res = await fetch("/api/v1/assessments/orchestrate", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-API-Key": apiKey
        },
        body: JSON.stringify({
          profile: profilePayload,
          engagement_id: orchEngagementId.trim() || null
        })
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(body.detail || `HTTP ${res.status}`);
      }
      setRunData(body);
      setAssetInventory(null);
      setRunId(body.run_id);
      setExcMessage(`Completed live orchestration run ${body.run_id} (${body.provider.toUpperCase()}).`);
      void loadRunHistory();
      await loadExceptions(body.provider, body.scope_id);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Live orchestration failed");
    } finally {
      setOrchRunning(false);
    }
  }

  async function triggerBatchRun(e: React.FormEvent) {
    e.preventDefault();
    setBatchRunning(true);
    setError(null);
    setExcMessage(null);
    try {
      const parsedTargets = JSON.parse(batchTargetsJson);
      if (!Array.isArray(parsedTargets)) {
        throw new Error("Batch targets manifest must be a JSON array of scope target objects.");
      }

      const payload: Record<string, unknown> = { targets: parsedTargets };
      if (batchIdInput.trim()) {
        payload.batch_id = batchIdInput.trim();
      }

      const res = await fetch("/api/v1/assessments/batch", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-API-Key": apiKey
        },
        body: JSON.stringify(payload)
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(body.detail || `HTTP ${res.status}`);
      }
      setBatchSummary(body);
      setExcMessage(
        `Completed batch '${body.batch_id}': ${body.completed_scopes}/${body.total_scopes} scopes succeeded.`
      );
      void loadRunHistory();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Batch run failed");
      setBatchSummary(null);
    } finally {
      setBatchRunning(false);
    }
  }

  async function submitException(e: React.FormEvent) {
    e.preventDefault();
    if (!runData) return;
    setExcSubmitting(true);
    setError(null);
    setExcMessage(null);
    try {
      const daysNum = Number(excValidDays);
      const expiresAt =
        Number.isFinite(daysNum) && daysNum > 0
          ? new Date(Date.now() + daysNum * 86400000).toISOString()
          : null;

      const res = await fetch("/api/v1/assessments/exceptions", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-API-Key": apiKey
        },
        body: JSON.stringify({
          fingerprint: excFingerprint.trim(),
          provider: runData.provider,
          scope_id: runData.scope_id,
          reason: excReason.trim(),
          approved_by: excApprovedBy.trim(),
          expires_at: expiresAt
        })
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(body.detail || `HTTP ${res.status}`);
      }
      setExcMessage(`Approved exception ${body.exception_id} for fingerprint ${body.fingerprint}.`);
      setExcReason("");
      await loadExceptions(runData.provider, runData.scope_id);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to register exception");
    } finally {
      setExcSubmitting(false);
    }
  }

  async function compareRuns() {
    setError(null);
    try {
      const params = new URLSearchParams({
        baseline_run_id: baselineRunId.trim(),
        target_run_id: targetRunId.trim()
      });
      const res = await fetch(`/api/v1/assessments/runs/compare?${params.toString()}`, {
        headers: { "X-API-Key": apiKey }
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(body.detail || `HTTP ${res.status}`);
      }
      setComparison(body);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to compare runs");
      setComparison(null);
    }
  }

  async function checkQuarterlySchedule() {
    setError(null);
    try {
      const params = new URLSearchParams({
        provider: schedProvider.trim(),
        scope_id: schedScopeId.trim()
      });
      const res = await fetch(`/api/v1/assessments/schedules/quarterly?${params.toString()}`, {
        headers: { "X-API-Key": apiKey }
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(body.detail || `HTTP ${res.status}`);
      }
      setQuarterlyStatus(body);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to load quarterly schedule");
      setQuarterlyStatus(null);
    }
  }

  async function downloadReport(format: "json" | "xlsx" | "pdf" | "csv") {
    if (!runData) return;
    try {
      const res = await fetch(
        `/api/v1/assessments/runs/${encodeURIComponent(runData.run_id)}/export?format=${format}`,
        { headers: { "X-API-Key": apiKey } }
      );
      if (!res.ok) {
        const detail = await res.text();
        setError(detail || `Failed to download ${format.toUpperCase()} report (${res.status}).`);
        return;
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${runData.run_id}.${format}`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (error) {
      setError(error instanceof Error ? error.message : `Failed to download ${format.toUpperCase()} report.`);
    }
  }

  const availableFrameworks = runData
    ? Array.from(new Set(runData.compliance_results.map((c) => c.framework))).sort()
    : [];

  const filteredCompliance = runData
    ? runData.compliance_results.filter((c) => {
        if (frameworkFilter && c.framework !== frameworkFilter) return false;
        if (complianceStatusFilter && c.status !== complianceStatusFilter) return false;
        if (complianceSearch.trim()) {
          const needle = complianceSearch.trim().toLowerCase();
          const text = `${c.framework} ${c.framework_version} ${c.control_id} ${c.control_title} ${c.status}`.toLowerCase();
          if (!text.includes(needle)) return false;
        }
        return true;
      })
    : [];
  const severityLevels = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"];
  const maxSeverityCount = Math.max(1, ...severityLevels.map((severity) => severityCounts[severity] ?? 0));

  return (
    <div className="container">
      <header className="header">
        <div>
          <h1>TIRcloud Posture Dashboard</h1>
          <p className="subtitle">Staarken Infosec — Multi-Cloud & IAM Security Assessment</p>
        </div>
      </header>

      <section className="controls">
        <input
          type="password"
          value={apiKey}
          onChange={(e) => setApiKey(e.target.value)}
          placeholder="X-API-Key"
        />
        <input
          type="text"
          value={runId}
          onChange={(e) => setRunId(e.target.value)}
          placeholder="Assessment Run ID (e.g. run-demo-2026)"
        />
        <button onClick={() => void loadRun()} disabled={loading}>
          {loading ? "Loading..." : "Load Assessment"}
        </button>
        <button type="button" className="secondary-btn" onClick={() => void loadRunHistory()}>
          Refresh History
        </button>
      </section>

      {error && <div className="error-banner">{error}</div>}
      {excMessage && <div className="success-banner">{excMessage}</div>}

      <section className="panel">
        <h2>Live Read-Only Assessment Orchestration</h2>
        <form className="exception-form" onSubmit={(e) => void triggerOrchestration(e)}>
          <select
            value={orchProvider}
            onChange={(e) => setOrchProvider(e.target.value as "aws" | "azure" | "gcp" | "kubernetes")}
          >
            <option value="aws">AWS</option>
            <option value="azure">Azure</option>
            <option value="gcp">GCP</option>
            <option value="kubernetes">Kubernetes</option>
          </select>
          <input
            type="text"
            required
            value={orchProfileId}
            onChange={(e) => setOrchProfileId(e.target.value)}
            placeholder="Profile ID"
          />
          <input
            type="text"
            required
            value={orchScopeId}
            onChange={(e) => setOrchScopeId(e.target.value)}
            placeholder="Scope ID (Account / Subscription / Project / Cluster)"
          />
          <input
            type="text"
            value={orchEngagementId}
            onChange={(e) => setOrchEngagementId(e.target.value)}
            placeholder="Approved Engagement ID (required in production)"
          />
          {(orchProvider === "aws" || orchProvider === "azure") && (
            <input
              type="text"
              value={orchRegion}
              onChange={(e) => setOrchRegion(e.target.value)}
              placeholder="Region (e.g. us-east-1 or eastus)"
            />
          )}
          {orchProvider === "azure" && (
            <>
              <input
                type="text"
                value={orchAzureTenant}
                onChange={(e) => setOrchAzureTenant(e.target.value)}
                placeholder="Azure Tenant ID (optional)"
              />
              <input
                type="text"
                value={orchAzureClientId}
                onChange={(e) => setOrchAzureClientId(e.target.value)}
                placeholder="Azure Client ID (optional)"
              />
              <input
                type="password"
                value={orchAzureClientSecret}
                onChange={(e) => setOrchAzureClientSecret(e.target.value)}
                placeholder="Azure Client Secret (optional)"
              />
            </>
          )}
          {orchProvider === "gcp" && (
            <input
              type="text"
              value={orchGcpCredentialsPath}
              onChange={(e) => setOrchGcpCredentialsPath(e.target.value)}
              placeholder="GCP Service Account JSON Path (optional)"
            />
          )}
          {orchProvider === "kubernetes" && (
            <input
              type="text"
              value={orchKubeconfigPath}
              onChange={(e) => setOrchKubeconfigPath(e.target.value)}
              placeholder="Kubeconfig Path (optional)"
            />
          )}
          <button type="submit" disabled={orchRunning}>
            {orchRunning ? "Orchestrating..." : "Run Live Orchestration"}
          </button>
        </form>
      </section>

      <section className="panel">
        <h2>Multi-Account / Multi-Scope Batch Runner</h2>
        <form onSubmit={(e) => void triggerBatchRun(e)}>
          <div className="controls">
            <input
              type="text"
              value={batchIdInput}
              onChange={(e) => setBatchIdInput(e.target.value)}
              placeholder="Optional Batch ID (e.g. batch-q4-2026)"
            />
            <button type="submit" disabled={batchRunning}>
              {batchRunning ? "Running Batch..." : "Execute Batch"}
            </button>
          </div>
          <textarea
            className="json-manifest"
            rows={8}
            value={batchTargetsJson}
            onChange={(e) => setBatchTargetsJson(e.target.value)}
          />
        </form>

        {batchSummary && (
          <div className="comparison-summary">
            <p>
              <strong>Batch:</strong> {batchSummary.batch_id} &nbsp;|&nbsp;
              <strong>Completed:</strong> {batchSummary.completed_scopes}/{batchSummary.total_scopes} &nbsp;|&nbsp;
              <strong>Failed:</strong> {batchSummary.failed_scopes} &nbsp;|&nbsp;
              <strong>Total Active Findings:</strong> {batchSummary.total_active_findings}
            </p>
            <table>
              <thead>
                <tr>
                  <th>Provider</th>
                  <th>Scope ID</th>
                  <th>Run ID</th>
                  <th>Status</th>
                  <th>Active Findings</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {batchSummary.results.map((r) => (
                  <tr key={r.run_id}>
                    <td>{r.provider.toUpperCase()}</td>
                    <td>{r.scope_id}</td>
                    <td>{r.run_id}</td>
                    <td>{r.status}</td>
                    <td>{r.active_findings_count}</td>
                    <td>
                      {r.status === "COMPLETED" ? (
                        <button
                          type="button"
                          className="link-btn"
                          onClick={() => void loadRun(r.run_id)}
                        >
                          Inspect
                        </button>
                      ) : (
                        <span>{r.error ?? "Failed"}</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {runHistory.length > 0 && (
        <section className="panel">
          <h2>Recent Assessment Runs ({runHistory.length})</h2>
          <table>
            <thead>
              <tr>
                <th>Run ID</th>
                <th>Provider</th>
                <th>Scope</th>
                <th>Coverage</th>
                <th>Completed (UTC)</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {runHistory.map((item) => (
                <tr key={item.run_id}>
                  <td>{item.run_id}</td>
                  <td>{item.provider.toUpperCase()}</td>
                  <td>{item.scope_id}</td>
                  <td>{item.coverage_percentage}%</td>
                  <td>{new Date(item.completed_at).toLocaleString()}</td>
                  <td>
                    <button
                      type="button"
                      className="link-btn"
                      onClick={() => void loadRun(item.run_id)}
                    >
                      Inspect
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      {runData && (
        <>
          <section className="cards">
            <div className="card">
              <span className="label">Provider / Scope</span>
              <strong>
                {runData.provider.toUpperCase()} ({runData.scope_id})
              </strong>
            </div>
            <div className="card">
              <span className="label">Overall Security Posture</span>
              <strong className={`overall-posture posture-${overallPosture.toLowerCase().replace(/_/g, "-")}`}>
                {overallPosture.replace(/_/g, " ")}
              </strong>
            </div>
            <div className="card">
              <span className="label">Permission Coverage</span>
              <strong>{runData.coverage_percentage}%</strong>
            </div>
            <div className="card">
              <span className="label">Matching Active Findings</span>
              <strong>{runData.active_findings.length}</strong>
            </div>
            <div className="card">
              <span className="label">Resolved / Suppressed</span>
              <strong>
                {runData.lifecycle_counts.resolved ?? 0} / {runData.lifecycle_counts.suppressed ?? 0}
              </strong>
            </div>
          </section>

          <section className="panel">
            <h2>Asset Inventory</h2>
            <p className="muted-note">
              Metadata-only assets observed in this run. No finding reported does not mean an asset
              is secure or externally unreachable.
            </p>
            <button
              type="button"
              onClick={() => void loadAssetInventory()}
              disabled={assetInventoryLoading}
            >
              {assetInventoryLoading ? "Loading assets..." : "Load Asset Inventory"}
            </button>
            {assetInventory && assetInventory.run_id === runData.run_id && (
              <>
                <p>
                  {assetInventory.total_assets === 0
                    ? "No resource snapshots were recorded for this run."
                    : `Showing ${assetInventory.offset + 1}-${Math.min(
                        assetInventory.offset + assetInventory.assets.length,
                        assetInventory.total_assets
                      )} of ${assetInventory.total_assets} assets.`}
                </p>
                {assetInventory.assets.length > 0 && (
                  <>
                    <table>
                      <thead>
                        <tr>
                          <th>Resource</th>
                          <th>Type</th>
                          <th>Region</th>
                          <th>Last assessed</th>
                          <th>Assessment result</th>
                          <th>Active findings</th>
                          <th>Finding IDs</th>
                        </tr>
                      </thead>
                      <tbody>
                        {assetInventory.assets.map((asset) => (
                          <tr key={`${asset.resource_type}:${asset.resource_id}`}>
                            <td>{asset.resource_id}</td>
                            <td>{asset.resource_type}</td>
                            <td>{asset.region || "-"}</td>
                            <td>{new Date(asset.last_assessed_at).toLocaleString()}</td>
                            <td>{asset.assessment_state}</td>
                            <td>{asset.active_finding_count}</td>
                            <td>{asset.finding_ids.join(", ") || "-"}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                    <div className="filter-actions">
                      <button
                        type="button"
                        className="secondary-btn"
                        disabled={assetInventory.offset === 0 || assetInventoryLoading}
                        onClick={() =>
                          void loadAssetInventory(
                            Math.max(0, assetInventory.offset - assetInventory.limit)
                          )
                        }
                      >
                        Previous
                      </button>
                      <button
                        type="button"
                        className="secondary-btn"
                        disabled={
                          assetInventory.offset + assetInventory.assets.length >=
                            assetInventory.total_assets || assetInventoryLoading
                        }
                        onClick={() =>
                          void loadAssetInventory(assetInventory.offset + assetInventory.limit)
                        }
                      >
                        Next
                      </button>
                    </div>
                  </>
                )}
              </>
            )}
          </section>

          <section className="panel severity-panel">
            <h2>Active Findings by Severity</h2>
            <div className="severity-chart" role="img" aria-label="Active finding counts by severity">
              {severityLevels.map((severity) => {
                const count = severityCounts[severity] ?? 0;
                return (
                  <div className="severity-bar-row" key={severity}>
                    <span className="severity-label">{severity}</span>
                    <div className="severity-bar-track">
                      <div
                        className={`severity-bar-fill severity-${severity.toLowerCase()}`}
                        style={{ width: `${(count / maxSeverityCount) * 100}%` }}
                      />
                    </div>
                    <strong className="severity-count">{count}</strong>
                  </div>
                );
              })}
            </div>
          </section>

          <section className="panel filter-panel">
            <h2>Filter & Search Findings</h2>
            <div className="filter-grid">
              <select value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)}>
                <option value="">All Severities</option>
                <option value="CRITICAL">CRITICAL</option>
                <option value="HIGH">HIGH</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="LOW">LOW</option>
                <option value="INFORMATIONAL">INFORMATIONAL</option>
              </select>

              <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
                <option value="">All Statuses</option>
                <option value="FAIL">FAIL</option>
                <option value="WARNING">WARNING</option>
                <option value="NOT_ASSESSED">NOT_ASSESSED</option>
                <option value="PASS">PASS</option>
              </select>

              <select value={lifecycleFilter} onChange={(e) => setLifecycleFilter(e.target.value)}>
                <option value="">All Lifecycles</option>
                <option value="NEW">NEW</option>
                <option value="RECURRING">RECURRING</option>
              </select>

              <input
                type="text"
                value={ruleFilter}
                onChange={(e) => setRuleFilter(e.target.value)}
                placeholder="Rule ID (e.g. STORAGE-PUBLIC-EXPOSURE)"
              />

              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Keyword search (resource, title, remediation)..."
              />
            </div>
            <div className="filter-actions">
              <button onClick={() => void loadRun()} disabled={loading}>
                Apply Filters
              </button>
              <button type="button" className="secondary-btn" onClick={resetFilters} disabled={loading}>
                Reset Filters
              </button>
            </div>
          </section>

          <section className="export-bar">
            <span>Export Full Run Report:</span>
            <button onClick={() => void downloadReport("json")}>JSON</button>
            <button onClick={() => void downloadReport("csv")}>CSV</button>
            <button onClick={() => void downloadReport("xlsx")}>Excel (.xlsx)</button>
            <button onClick={() => void downloadReport("pdf")}>PDF</button>
          </section>

          <section className="panel">
            <h2>Active Findings ({runData.active_findings.length})</h2>
            <table>
              <thead>
                <tr>
                  <th>Lifecycle</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>Evidence confidence</th>
                  <th>Rule</th>
                  <th>Resource</th>
                  <th>Title</th>
                  <th>Details</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {runData.active_findings.length === 0 ? (
                  <tr>
                    <td colSpan={9}>No findings match the current filter criteria.</td>
                  </tr>
                ) : (
                  runData.active_findings.map((item) => (
                    <tr key={item.finding.finding_id}>
                      <td>{item.lifecycle_state}</td>
                      <td>{item.finding.severity}</td>
                      <td>{item.finding.status}</td>
                      <td>{item.finding.confidence}</td>
                      <td>{item.finding.rule_id}</td>
                      <td>{item.finding.resource_id}</td>
                      <td>{item.finding.title}</td>
                      <td>
                        <details className="finding-details">
                          <summary>View details</summary>
                          <div className="finding-detail-content">
                            <p>
                              <strong>Validation status:</strong>{" "}
                              {item.finding.validation_status}
                            </p>
                            <p>
                              <strong>Risk explanation:</strong>{" "}
                              {item.finding.risk_explanation}
                            </p>
                            <p>
                              <strong>Remediation:</strong>{" "}
                              {item.finding.remediation || "No remediation guidance available."}
                            </p>
                            <strong>Technical evidence</strong>
                            {item.finding.evidence && Object.keys(item.finding.evidence).length > 0 ? (
                              <pre className="finding-evidence">
                                {JSON.stringify(item.finding.evidence, null, 2)}
                              </pre>
                            ) : (
                              <p>No technical evidence was returned.</p>
                            )}
                          </div>
                        </details>
                      </td>
                      <td>
                        <button
                          type="button"
                          className="link-btn"
                          onClick={() => setExcFingerprint(item.fingerprint)}
                        >
                          Select for Waiver
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </section>

          <section className="panel">
            <h2>Approve Finding Exception</h2>
            <form className="exception-form" onSubmit={(e) => void submitException(e)}>
              <input
                type="text"
                required
                value={excFingerprint}
                onChange={(e) => setExcFingerprint(e.target.value)}
                placeholder="Finding Fingerprint (or click 'Select for Waiver' above)"
              />
              <input
                type="text"
                required
                value={excReason}
                onChange={(e) => setExcReason(e.target.value)}
                placeholder="Business justification / compensating control reason..."
              />
              <input
                type="text"
                required
                value={excApprovedBy}
                onChange={(e) => setExcApprovedBy(e.target.value)}
                placeholder="Approved By (email or role)"
              />
              <input
                type="number"
                min={1}
                max={365}
                value={excValidDays}
                onChange={(e) => setExcValidDays(e.target.value)}
                placeholder="Validity (days)"
              />
              <button type="submit" disabled={excSubmitting}>
                {excSubmitting ? "Saving..." : "Approve Exception"}
              </button>
            </form>
          </section>

          <section className="panel">
            <h2>Registered Exceptions ({exceptionsList.length})</h2>
            <table>
              <thead>
                <tr>
                  <th>Exception ID</th>
                  <th>Fingerprint</th>
                  <th>Reason</th>
                  <th>Approved By</th>
                  <th>Expires</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {exceptionsList.length === 0 ? (
                  <tr>
                    <td colSpan={6}>No exceptions registered for this scope.</td>
                  </tr>
                ) : (
                  exceptionsList.map((exc) => (
                    <tr key={exc.exception_id}>
                      <td>{exc.exception_id}</td>
                      <td>{exc.fingerprint}</td>
                      <td>{exc.reason}</td>
                      <td>{exc.approved_by}</td>
                      <td>{exc.expires_at ? new Date(exc.expires_at).toLocaleDateString() : "No expiry"}</td>
                      <td>
                        <button
                          type="button"
                          className="danger-btn"
                          onClick={() => void revokeException(exc.exception_id)}
                        >
                          Revoke
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </section>

          <section className="panel">
            <h2>Compliance Controls ({filteredCompliance.length} of {runData.compliance_results.length})</h2>
            <div className="filter-grid">
              <select
                value={frameworkFilter}
                onChange={(e) => setFrameworkFilter(e.target.value)}
              >
                <option value="">All Frameworks</option>
                {availableFrameworks.map((fw) => (
                  <option key={fw} value={fw}>
                    {fw}
                  </option>
                ))}
              </select>

              <select
                value={complianceStatusFilter}
                onChange={(e) => setComplianceStatusFilter(e.target.value)}
              >
                <option value="">All Control Statuses</option>
                <option value="FAIL">FAIL</option>
                <option value="WARNING">WARNING</option>
                <option value="NOT_ASSESSED">NOT_ASSESSED</option>
                <option value="PASS">PASS</option>
              </select>

              <input
                type="text"
                value={complianceSearch}
                onChange={(e) => setComplianceSearch(e.target.value)}
                placeholder="Search control ID or title..."
              />
            </div>
            <div className="filter-actions" style={{ marginBottom: "12px" }}>
              <button
                type="button"
                className="secondary-btn"
                onClick={() => {
                  setFrameworkFilter("");
                  setComplianceStatusFilter("");
                  setComplianceSearch("");
                }}
              >
                Reset Compliance Filters
              </button>
            </div>
            <table>
              <thead>
                <tr>
                  <th>Framework</th>
                  <th>Control</th>
                  <th>Title</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {filteredCompliance.length === 0 ? (
                  <tr>
                    <td colSpan={4}>No compliance controls match the current filter.</td>
                  </tr>
                ) : (
                  filteredCompliance.map((c) => (
                    <tr key={`${c.framework}-${c.control_id}`}>
                      <td>
                        {c.framework} ({c.framework_version})
                      </td>
                      <td>{c.control_id}</td>
                      <td>{c.control_title}</td>
                      <td>{c.status}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </section>
        </>
      )}

      <section className="panel">
        <h2>Historical Run Comparison (Baseline vs. Target)</h2>
        <div className="controls">
          <input
            type="text"
            value={baselineRunId}
            onChange={(e) => setBaselineRunId(e.target.value)}
            placeholder="Baseline Run ID (e.g. run-q1)"
          />
          <input
            type="text"
            value={targetRunId}
            onChange={(e) => setTargetRunId(e.target.value)}
            placeholder="Target Run ID (e.g. run-q2)"
          />
          <button type="button" onClick={() => void compareRuns()}>
            Compare Runs
          </button>
        </div>

        {comparison && (
          <div className="comparison-summary">
            <p>
              <strong>New Findings:</strong> {comparison.newly_introduced.length} &nbsp;|&nbsp;
              <strong>Resolved Since Baseline:</strong> {comparison.resolved_since_baseline.length} &nbsp;|&nbsp;
              <strong>Recurring:</strong> {comparison.recurring_findings.length}
            </p>
            <p className="muted-note">
              Severity Delta ({comparison.baseline_run_id} &rarr; {comparison.target_run_id}):{" "}
              {Object.entries(comparison.severity_delta)
                .map(([k, v]) => `${k}: ${v >= 0 ? `+${v}` : v}`)
                .join(", ")}
            </p>
            <p>
              <strong>Asset changes:</strong>{" "}
              Added {comparison.asset_change_counts.ADDED ?? 0} &nbsp;|&nbsp;
              Removed {comparison.asset_change_counts.REMOVED ?? 0} &nbsp;|&nbsp;
              Changed {comparison.asset_change_counts.CHANGED ?? 0}
            </p>
            {comparison.asset_changes.length > 0 && (
              <table>
                <thead>
                  <tr>
                    <th>Change</th>
                    <th>Resource</th>
                    <th>Type</th>
                    <th>Region</th>
                    <th>Changed fields</th>
                  </tr>
                </thead>
                <tbody>
                  {comparison.asset_changes.map((change) => (
                    <tr key={`${change.change_type}:${change.resource_type}:${change.resource_id}`}>
                      <td>{change.change_type}</td>
                      <td>{change.resource_id}</td>
                      <td>{change.resource_type}</td>
                      <td>{change.region || "-"}</td>
                      <td>{change.changed_fields.join(", ") || "-"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}
      </section>

      <section className="panel">
        <h2>Quarterly Assessment Schedule Status</h2>
        <div className="controls">
          <input
            type="text"
            value={schedProvider}
            onChange={(e) => setSchedProvider(e.target.value)}
            placeholder="Provider (aws, azure, gcp, kubernetes)"
          />
          <input
            type="text"
            value={schedScopeId}
            onChange={(e) => setSchedScopeId(e.target.value)}
            placeholder="Scope ID (account, subscription, project, cluster)"
          />
          <button type="button" onClick={() => void checkQuarterlySchedule()}>
            Check Schedule
          </button>
        </div>

        {quarterlyStatus && (
          <div className="comparison-summary">
            <p>
              <strong>Quarter:</strong> {quarterlyStatus.current_quarter} &nbsp;|&nbsp;
              <strong>Due Now:</strong> {quarterlyStatus.is_due ? "YES" : "NO"} &nbsp;|&nbsp;
              <strong>Days Until Next Cycle:</strong> {quarterlyStatus.days_until_due}
            </p>
            <p className="muted-note">
              Last Run: {quarterlyStatus.last_run_id ?? "None"} &nbsp;|&nbsp; Next Scheduled:{" "}
              {new Date(quarterlyStatus.next_scheduled_at).toLocaleDateString()}
            </p>
          </div>
        )}
      </section>
    </div>
  );
}
