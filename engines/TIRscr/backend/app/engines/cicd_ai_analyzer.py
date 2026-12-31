from __future__ import annotations

import re
from pathlib import Path
from typing import List

from app.core.security import mask_secret
from app.engines.language_detector import DEFAULT_EXCLUDED_DIRS
from app.schemas.finding import Confidence, Finding, Severity

GHA_WRITE_ALL_RE = re.compile(r"^\s*permissions\s*:\s*write-all\b")
GHA_UNPINNED_BRANCH_RE = re.compile(r"uses\s*:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)@(main|master)\b")
GHA_SCRIPT_INJ_RE = re.compile(
    r"\$\{\{\s*github\.event\.(?:issue\.title|issue\.body|pull_request\.title|pull_request\.body|comment\.body|head_commit\.message)\s*\}\}"
)

LLM_UNSAFE_EXEC_RE = re.compile(
    r"\b(?:eval|exec)\s*\([^)]*(?:choices\[0\]|llm_output|llm_response|ai_output|model_response|completion)"
)
LLM_PROMPT_INJ_RE = re.compile(
    r"""['"]role['"]\s*:\s*['"]system['"].*(?:f['"][^'"]*\{(?:user_input|query|prompt|request\.)|(?:\+\s*(?:user_input|req\.|request\.)))""",
    re.IGNORECASE,
)
AI_PROVIDER_KEY_RE = re.compile(r"(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35})")

INSECURE_COOKIE_RE = re.compile(
    r"(?:set_cookie\s*\([^)]*(?:httponly\s*=\s*False|secure\s*=\s*False)|httpOnly\s*:\s*false|secure\s*:\s*false)"
)
UNSAFE_UPLOAD_RE = re.compile(r"\.save\s*\(\s*os\.path\.join\s*\([^)]*\.filename\s*\)\s*\)")
SENSITIVE_LOG_RE = re.compile(
    r"(?:logging|logger)\.(?:debug|info|warning|error)\s*\([^)]*(?:password|passwd|secret_key|access_token)\b",
    re.IGNORECASE,
)


def _snippet(lines: List[str], line_no: int, radius: int = 2) -> str:
    start = max(1, line_no - radius)
    end = min(len(lines), line_no + radius)
    return "\n".join(f"{i:>4} | {lines[i - 1]}" for i in range(start, end + 1))


class CicdAiAnalyzer:
    """Offline static checks for CI/CD pipelines, AI/LLM applications, and extended SOW 3.2 controls."""

    def scan(self, target_dir: Path) -> List[Finding]:
        findings: List[Finding] = []
        counter = 0

        for path in sorted(target_dir.rglob("*")):
            if any(part in DEFAULT_EXCLUDED_DIRS for part in path.parts) or not path.is_file():
                continue

            rel = str(path.relative_to(target_dir)).replace("\\", "/")
            ext = path.suffix.lower()

            try:
                lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                continue

            # 1. CI/CD Pipeline Security (GitHub Actions / GitLab CI)
            is_workflow = (
                ".github/workflows/" in rel
                or rel.endswith(".gitlab-ci.yml")
                or rel.endswith(".gitlab-ci.yaml")
            ) and ext in {".yml", ".yaml"}

            if is_workflow:
                for ln, line in enumerate(lines, start=1):
                    if line.strip().startswith("#"):
                        continue
                    if GHA_WRITE_ALL_RE.search(line):
                        counter += 1
                        findings.append(
                            Finding(
                                finding_id=f"TIR-CICD-{counter:04d}",
                                vulnerability_name="Over-Broad CI/CD Token Permissions (write-all)",
                                severity=Severity.HIGH,
                                cwe="CWE-250",
                                owasp_mapping="A02:2025 - Security Misconfiguration",
                                affected_file=rel,
                                line_start=ln,
                                line_end=ln,
                                code_snippet=_snippet(lines, ln),
                                description="CI/CD workflow grants unrestricted write-all token permissions.",
                                impact="A compromised step or dependency can push malicious commits, tags, or releases.",
                                attack_scenario="Malicious build script uses GITHUB_TOKEN to tamper with repository releases.",
                                recommendation="Restrict top-level permissions to read-only and grant minimal job-level scopes.",
                                confidence=Confidence.HIGH,
                                source_engine="TIRscr-CICD",
                                rule_id="staarken.cicd.gha.write-all-permissions",
                            )
                        )
                    if GHA_UNPINNED_BRANCH_RE.search(line):
                        counter += 1
                        findings.append(
                            Finding(
                                finding_id=f"TIR-CICD-{counter:04d}",
                                vulnerability_name="Unpinned CI/CD Action Reference (@main/@master)",
                                severity=Severity.MEDIUM,
                                cwe="CWE-829",
                                owasp_mapping="A08:2025 - Software or Data Integrity Failures",
                                affected_file=rel,
                                line_start=ln,
                                line_end=ln,
                                code_snippet=_snippet(lines, ln),
                                description="Workflow executes a third-party Action referenced by mutable branch name.",
                                impact="Upstream compromise immediately injects attacker code into the build pipeline.",
                                attack_scenario="Maintainer account compromise pushes malicious code to main branch of referenced Action.",
                                recommendation="Pin third-party Actions to a full 40-character immutable commit SHA.",
                                confidence=Confidence.HIGH,
                                source_engine="TIRscr-CICD",
                                rule_id="staarken.cicd.gha.unpinned-branch-action",
                            )
                        )
                    if GHA_SCRIPT_INJ_RE.search(line):
                        counter += 1
                        findings.append(
                            Finding(
                                finding_id=f"TIR-CICD-{counter:04d}",
                                vulnerability_name="GitHub Actions Shell Script Injection",
                                severity=Severity.CRITICAL,
                                cwe="CWE-78",
                                owasp_mapping="A05:2025 - Injection",
                                affected_file=rel,
                                line_start=ln,
                                line_end=ln,
                                code_snippet=_snippet(lines, ln),
                                description="Untrusted GitHub event field interpolated directly inside a workflow shell command.",
                                impact="Arbitrary command execution inside CI runners and exfiltration of pipeline secrets.",
                                attack_scenario="External attacker opens a PR/issue with shell metacharacters in the title or body.",
                                recommendation="Assign the expression to an env variable and reference it safely via double-quoted shell variable.",
                                confidence=Confidence.HIGH,
                                source_engine="TIRscr-CICD",
                                rule_id="staarken.cicd.gha.script-injection",
                            )
                        )

            # 2. AI/LLM Security + Extended SOW 3.2 Controls (Python / JS / TS)
            if ext in {".py", ".js", ".ts", ".jsx", ".tsx"}:
                for ln, line in enumerate(lines, start=1):
                    s = line.strip()
                    if s.startswith(("#", "//", "/*", "*")):
                        continue

                    if LLM_UNSAFE_EXEC_RE.search(line):
                        counter += 1
                        findings.append(
                            Finding(
                                finding_id=f"TIR-AI-{counter:04d}",
                                vulnerability_name="Unsafe Execution of LLM Output (Prompt-to-RCE)",
                                severity=Severity.CRITICAL,
                                cwe="CWE-95",
                                owasp_mapping="LLM05:2025 - Improper Output Handling",
                                affected_file=rel,
                                line_start=ln,
                                line_end=ln,
                                code_snippet=_snippet(lines, ln),
                                description="LLM model response is passed directly into dynamic code execution (eval/exec).",
                                impact="Prompt injection escalates directly to arbitrary server-side code execution.",
                                attack_scenario="Attacker crafts prompt causing the model to emit malicious code executed by eval/exec.",
                                recommendation="Never execute LLM output directly; validate structured JSON tool calls against strict allowlists.",
                                confidence=Confidence.HIGH,
                                source_engine="TIRscr-AI",
                                rule_id="staarken.ai.llm.unsafe-eval-output",
                            )
                        )

                    if LLM_PROMPT_INJ_RE.search(line):
                        counter += 1
                        findings.append(
                            Finding(
                                finding_id=f"TIR-AI-{counter:04d}",
                                vulnerability_name="Direct Prompt Injection into System Instructions",
                                severity=Severity.HIGH,
                                cwe="CWE-74",
                                owasp_mapping="LLM01:2025 - Prompt Injection",
                                affected_file=rel,
                                line_start=ln,
                                line_end=ln,
                                code_snippet=_snippet(lines, ln),
                                description="Untrusted user input is interpolated directly into the LLM system prompt.",
                                impact="Attackers can override safety boundaries, extract system prompts, or hijack tool calls.",
                                attack_scenario="User supplies instruction-override text injected into the privileged system role.",
                                recommendation="Keep system prompts static and isolate untrusted input in separate user messages.",
                                confidence=Confidence.MEDIUM,
                                source_engine="TIRscr-AI",
                                rule_id="staarken.ai.llm.system-prompt-injection",
                            )
                        )

                    key_m = AI_PROVIDER_KEY_RE.search(line)
                    if key_m:
                        counter += 1
                        masked = line.replace(key_m.group(0), mask_secret(key_m.group(0), 4, 0))
                        findings.append(
                            Finding(
                                finding_id=f"TIR-AI-{counter:04d}",
                                vulnerability_name="Hardcoded AI/LLM Provider API Key",
                                severity=Severity.HIGH,
                                cwe="CWE-798",
                                owasp_mapping="A07:2025 - Authentication Failures",
                                affected_file=rel,
                                line_start=ln,
                                line_end=ln,
                                code_snippet=masked.strip(),
                                description="Exposed AI/LLM provider API key found in source code.",
                                impact="Unauthorized model consumption, quota exhaustion, and exposure of private fine-tuned models/data.",
                                attack_scenario="Attacker extracts the key from repository artifacts and invokes paid AI APIs.",
                                recommendation="Revoke the exposed API key immediately and inject secrets via environment variables or a vault.",
                                confidence=Confidence.HIGH,
                                source_engine="TIRscr-AI",
                                rule_id="staarken.ai.llm.hardcoded-provider-key",
                                is_secret=True,
                            )
                        )

                    if INSECURE_COOKIE_RE.search(line):
                        counter += 1
                        findings.append(
                            Finding(
                                finding_id=f"TIR-EXT-{counter:04d}",
                                vulnerability_name="Insecure Session Cookie Configuration",
                                severity=Severity.MEDIUM,
                                cwe="CWE-614",
                                owasp_mapping="A02:2025 - Security Misconfiguration",
                                affected_file=rel,
                                line_start=ln,
                                line_end=ln,
                                code_snippet=_snippet(lines, ln),
                                description="Cookie explicitly disables HttpOnly or Secure attribute.",
                                impact="Session cookies can be stolen via XSS or cleartext network interception.",
                                attack_scenario="Attacker reads document.cookie or captures cookie over HTTP to hijack sessions.",
                                recommendation="Enforce HttpOnly=True, Secure=True, and SameSite=Lax/Strict on session cookies.",
                                confidence=Confidence.HIGH,
                                source_engine="TIRscr-SAST",
                                rule_id="staarken.python.session.insecure-cookie",
                            )
                        )

                    if UNSAFE_UPLOAD_RE.search(line):
                        counter += 1
                        findings.append(
                            Finding(
                                finding_id=f"TIR-EXT-{counter:04d}",
                                vulnerability_name="Unsafe File Upload Handling (Raw Filename)",
                                severity=Severity.HIGH,
                                cwe="CWE-434",
                                owasp_mapping="A06:2025 - Insecure Design",
                                affected_file=rel,
                                line_start=ln,
                                line_end=ln,
                                code_snippet=_snippet(lines, ln),
                                description="Uploaded file saved using unsanitized client-controlled filename.",
                                impact="Path traversal overwrite or arbitrary executable upload on the application host.",
                                attack_scenario="Attacker uploads a file named '../../app/main.py' or an executable script.",
                                recommendation="Validate allowed extensions, generate UUID filenames, and store outside executable paths.",
                                confidence=Confidence.HIGH,
                                source_engine="TIRscr-SAST",
                                rule_id="staarken.python.upload.unsanitized-filename",
                            )
                        )

                    if SENSITIVE_LOG_RE.search(line):
                        counter += 1
                        findings.append(
                            Finding(
                                finding_id=f"TIR-EXT-{counter:04d}",
                                vulnerability_name="Sensitive Information Exposure in Logs",
                                severity=Severity.MEDIUM,
                                cwe="CWE-532",
                                owasp_mapping="A09:2025 - Security Logging and Alerting Failures",
                                affected_file=rel,
                                line_start=ln,
                                line_end=ln,
                                code_snippet=_snippet(lines, ln),
                                description="Potentially sensitive credential or token reference passed into application logs.",
                                impact="Log aggregators and support staff gain access to plaintext credentials or tokens.",
                                attack_scenario="Attacker with read access to log files harvests user passwords or session tokens.",
                                recommendation="Redact or omit credentials, tokens, and PII before logging.",
                                confidence=Confidence.MEDIUM,
                                source_engine="TIRscr-SAST",
                                rule_id="staarken.python.logging.sensitive-data",
                            )
                        )

                    if re.search(r"(?i)(?:allow_dangerous_tools\s*=\s*True|allow_dangerous_code\s*=\s*True|Tool\s*\([^)]*(?:shell|subprocess|os\.system))", line):
                        counter += 1
                        findings.append(
                            Finding(
                                finding_id=f"TIR-AI-{counter:04d}",
                                vulnerability_name="LLM Agent Excessive Agency / Dangerous Tool Access",
                                severity=Severity.HIGH,
                                cwe="CWE-269",
                                owasp_mapping="LLM06:2025 - Excessive Agency",
                                affected_file=rel,
                                line_start=ln,
                                line_end=ln,
                                code_snippet=_snippet(lines, ln),
                                description="AI/LLM agent enables dangerous shell or code-execution tools without strict human approval gates.",
                                impact="Indirect prompt injection may trigger unauthorized host commands or destructive API actions.",
                                attack_scenario="Untrusted retrieved content persuades the agent to invoke an unrestricted tool.",
                                recommendation="Disable dangerous tools, apply least-privilege allowlisted tool schemas, and require human-in-the-loop confirmation for mutating operations.",
                                confidence=Confidence.MEDIUM,
                                source_engine="TIRscr-AI",
                                rule_id="staarken.ai.llm.excessive-agency",
                            )
                        )

            # 3. Kubernetes Security Posture (YAML manifests)
            if ext in {".yml", ".yaml"} and not is_workflow:
                full_txt = "\n".join(lines)
                is_k8s = bool(re.search(r"^apiVersion\s*:", full_txt, re.MULTILINE) and re.search(r"^kind\s*:", full_txt, re.MULTILINE))
                if is_k8s:
                    for ln, line in enumerate(lines, start=1):
                        if line.strip().startswith("#"):
                            continue
                        if re.search(r"\bprivileged\s*:\s*true\b", line, re.IGNORECASE):
                            counter += 1
                            findings.append(Finding(
                                finding_id=f"TIR-K8S-{counter:04d}",
                                vulnerability_name="Kubernetes Container Runs Privileged",
                                severity=Severity.HIGH, cwe="CWE-250", owasp_mapping="A02:2025 - Security Misconfiguration",
                                affected_file=rel, line_start=ln, line_end=ln, code_snippet=_snippet(lines, ln),
                                description="Pod securityContext enables privileged: true, bypassing container isolation.",
                                impact="Container escape exposes the underlying Kubernetes node.",
                                attack_scenario="Attacker exploits a workload flaw and accesses host devices.",
                                recommendation="Set privileged: false, allowPrivilegeEscalation: false, and drop ALL Linux capabilities.",
                                confidence=Confidence.HIGH, source_engine="TIRscr-K8s", artifact_kind="config",
                                rule_id="staarken.k8s.privileged-container",
                            ))
                        elif re.search(r"\bhostNetwork\s*:\s*true\b", line, re.IGNORECASE):
                            counter += 1
                            findings.append(Finding(
                                finding_id=f"TIR-K8S-{counter:04d}",
                                vulnerability_name="Kubernetes Pod Uses hostNetwork",
                                severity=Severity.MEDIUM, cwe="CWE-250", owasp_mapping="A02:2025 - Security Misconfiguration",
                                affected_file=rel, line_start=ln, line_end=ln, code_snippet=_snippet(lines, ln),
                                description="Pod shares the host network namespace.",
                                impact="Exposure of node-local services and traffic sniffing inside the node namespace.",
                                attack_scenario="Compromised pod accesses kubelet or node loopback endpoints.",
                                recommendation="Remove hostNetwork: true and isolate workloads with Kubernetes NetworkPolicy.",
                                confidence=Confidence.HIGH, source_engine="TIRscr-K8s", artifact_kind="config",
                                rule_id="staarken.k8s.host-network",
                            ))
                        elif re.search(r"\brunAsUser\s*:\s*0\b", line, re.IGNORECASE):
                            counter += 1
                            findings.append(Finding(
                                finding_id=f"TIR-K8S-{counter:04d}",
                                vulnerability_name="Kubernetes Workload Explicitly Runs as Root (UID 0)",
                                severity=Severity.MEDIUM, cwe="CWE-250", owasp_mapping="A02:2025 - Security Misconfiguration",
                                affected_file=rel, line_start=ln, line_end=ln, code_snippet=_snippet(lines, ln),
                                description="securityContext sets runAsUser: 0.",
                                impact="Higher blast radius during container or runtime exploitation.",
                                attack_scenario="Attacker gains UID 0 inside the container.",
                                recommendation="Set runAsNonRoot: true and a non-zero runAsUser (e.g., 10001).",
                                confidence=Confidence.HIGH, source_engine="TIRscr-K8s", artifact_kind="config",
                                rule_id="staarken.k8s.run-as-root",
                            ))

            # 4. Terraform IaC Checks (.tf)
            if ext == ".tf":
                for ln, line in enumerate(lines, start=1):
                    if line.strip().startswith(("#", "//")):
                        continue
                    if re.search(r'"0\.0\.0\.0/0"', line) and any(k in "\n".join(lines[max(0, ln - 5):ln + 2]).lower() for k in ("ingress", "cidr_blocks", "source_range")):
                        counter += 1
                        findings.append(Finding(
                            finding_id=f"TIR-TF-{counter:04d}",
                            vulnerability_name="Terraform Security Group Open to 0.0.0.0/0",
                            severity=Severity.HIGH, cwe="CWE-284", owasp_mapping="A02:2025 - Security Misconfiguration",
                            affected_file=rel, line_start=ln, line_end=ln, code_snippet=_snippet(lines, ln),
                            description="Ingress CIDR block permits access from the entire internet (0.0.0.0/0).",
                            impact="Exposed admin or internal ports invite automated exploitation.",
                            attack_scenario="Internet scanners directly reach the exposed service port.",
                            recommendation="Restrict cidr_blocks to explicit corporate VPN/bastion CIDRs.",
                            confidence=Confidence.MEDIUM, source_engine="TIRscr-Terraform", artifact_kind="config",
                            rule_id="staarken.tf.open-ingress-cidr",
                        ))
                    elif re.search(r"\bpublicly_accessible\s*=\s*true\b", line, re.IGNORECASE):
                        counter += 1
                        findings.append(Finding(
                            finding_id=f"TIR-TF-{counter:04d}",
                            vulnerability_name="Terraform Cloud Database/Resource Publicly Accessible",
                            severity=Severity.HIGH, cwe="CWE-284", owasp_mapping="A02:2025 - Security Misconfiguration",
                            affected_file=rel, line_start=ln, line_end=ln, code_snippet=_snippet(lines, ln),
                            description="Resource explicitly sets publicly_accessible = true.",
                            impact="Direct internet exposure of data stores increases brute-force and exploit risk.",
                            attack_scenario="Unauthenticated attacker discovers public endpoint and targets database auth.",
                            recommendation="Set publicly_accessible = false and place data stores in private subnets.",
                            confidence=Confidence.HIGH, source_engine="TIRscr-Terraform", artifact_kind="config",
                            rule_id="staarken.tf.publicly-accessible",
                        ))
                    elif re.search(r"\b(?:storage_encrypted|encrypted)\s*=\s*false\b", line, re.IGNORECASE):
                        counter += 1
                        findings.append(Finding(
                            finding_id=f"TIR-TF-{counter:04d}",
                            vulnerability_name="Terraform Storage Encryption Disabled",
                            severity=Severity.MEDIUM, cwe="CWE-311", owasp_mapping="A04:2025 - Cryptographic Failures",
                            affected_file=rel, line_start=ln, line_end=ln, code_snippet=_snippet(lines, ln),
                            description="Storage/volume encryption at rest is explicitly disabled.",
                            impact="Exposure of snapshots or disks reveals plaintext sensitive data.",
                            attack_scenario="Misconfigured snapshot sharing exposes unencrypted records.",
                            recommendation="Set encrypted = true (or storage_encrypted = true) using a KMS CMK.",
                            confidence=Confidence.HIGH, source_engine="TIRscr-Terraform", artifact_kind="config",
                            rule_id="staarken.tf.encryption-disabled",
                        ))

        return findings