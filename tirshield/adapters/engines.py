"""Concrete adapters for all 11 isolated engines in the TIR ecosystem."""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Any

import httpx

from tirshield.adapters.base import EngineAdapter
from tirshield.models import (
    AdapterExecutionResult,
    ArtifactRecord,
    EngineExecutionMode,
    EngineHealth,
    EngineStatus,
    JobExecutionSpec,
    JobStatus,
    SEVERITY_RANK,
)
from tirshield.normalizer import normalize_payload, normalize_report_file
from tirshield.security import redact_secrets, safe_extract_zip, sha256_file, tail_text


def _first_artifact(spec: JobExecutionSpec, kinds: set[str], exts: set[str] | None = None) -> ArtifactRecord | None:
    for art in spec.artifacts:
        if art.detected_kind in kinds:
            return art
        if exts and art.extension.lower() in exts:
            return art
    return None


def _http_health_sync(
    url: str,
    timeout: float = 1.5,
    expected_key: str | None = None,
    expected_value: str | None = None,
) -> tuple[bool, str]:
    try:
        with httpx.Client(timeout=timeout, trust_env=False, follow_redirects=False) as client:
            resp = client.get(url)
            if not (200 <= resp.status_code < 300):
                return False, f"HTTP {resp.status_code}"
            if expected_key is not None:
                data = resp.json()
                if not isinstance(data, dict) or expected_key not in data:
                    return False, "HTTP 200 (unexpected service)"
                if expected_value is not None and str(data.get(expected_key)) != expected_value:
                    return False, "HTTP 200 (unexpected service)"
            return True, f"HTTP {resp.status_code}"
    except Exception as exc:
        return False, str(exc.__class__.__name__)


def _resolve_local_file(raw_path: Any) -> Path | None:
    if not raw_path:
        return None
    p = Path(str(raw_path).strip().strip('"')).expanduser()
    if p.exists() and p.is_file():
        return p.resolve()
    return None


def _resolve_local_path(raw_path: Any) -> Path | None:
    if not raw_path:
        return None
    p = Path(str(raw_path).strip().strip('"')).expanduser()
    if p.exists():
        return p.resolve()
    return None


# 1. TIR (Android APK)
class TIRAdapter(EngineAdapter):
    engine_id = "tir"
    category = "Mobile (Android)"
    execution_mode = EngineExecutionMode.CLI_SUBPROCESS
    setup_hint = "Run: python -m venv venv; .\\venv\\Scripts\\pip install -r requirements.txt inside TIR/"

    def build_command(self, spec: JobExecutionSpec, output_dir: Path) -> tuple[list[str], Path, list[Path], str | None]:
        local_apk = _resolve_local_file(spec.parameters.get("apk_path"))
        art = _first_artifact(spec, {"android_package"}, {".apk", ".aab", ".apks", ".xapk"})
        apk_target = str(local_apk) if local_apk else (art.stored_path if art else None)
        memdump = _resolve_local_file(spec.parameters.get("memdump_path"))
        action = str(spec.parameters.get("action") or "scan").strip().lower()
        py, _ = self._interpreter_or_raise()
        if not py:
            raise ValueError("TIR isolated Python interpreter not found.")

        app_py = str(self.engine_dir / "app.py")
        if action == "memdump_scan" or (not apk_target and memdump and action == "scan"):
            if not memdump:
                raise ValueError("TIR memory dump scan requires memdump_path.")
            mem_out = output_dir / "memdump_findings.json"
            argv = [py, app_py, "memdump-scan", "--dump", str(memdump), "--output", str(mem_out), "--redact"]
            return argv, self.engine_dir, [mem_out], None

        if action == "sbom":
            if not apk_target:
                raise ValueError("TIR SBOM export requires an Android artifact (.apk/.aab/.apks/.xapk).")
            sfmt = str(spec.parameters.get("sbom_format") or "cyclonedx").lower()
            if sfmt not in {"cyclonedx", "spdx"}:
                sfmt = "cyclonedx"
            sbom_out = output_dir / f"tir_sbom_{sfmt}.json"
            argv = [py, app_py, "sbom", "--apk", apk_target, "--format", sfmt, "--output", str(sbom_out)]
            return argv, self.engine_dir, [sbom_out], None

        if action == "coverage":
            cov_out = output_dir / "tir_coverage_matrix.json"
            return [py, app_py, "coverage", "--output", str(cov_out)], self.engine_dir, [cov_out], None

        if action == "api_gen":
            if not apk_target:
                raise ValueError("TIR api-gen requires an APK path or upload.")
            oa_out = output_dir / "discovered_openapi.json"
            cfg_out = output_dir / "draft_api_test_config.json"
            return [py, app_py, "api-gen", "--apk", apk_target, "--openapi-out", str(oa_out), "--config-out", str(cfg_out)], self.engine_dir, [oa_out, cfg_out], None

        if action == "api_test":
            oa_spec = _resolve_local_file(spec.parameters.get("openapi_path"))
            if not oa_spec:
                raise ValueError("TIR api-test requires openapi_path (OpenAPI/Swagger JSON/YAML).")
            out_json = output_dir / "tir_api_report.json"
            return [py, app_py, "api-test", "--openapi", str(oa_spec), "--format", "json", "--output", str(out_json), "--redact"], self.engine_dir, [out_json], None

        if action == "logic_eval":
            wf_file = _resolve_local_file(spec.parameters.get("openapi_path"))
            if not wf_file:
                raise ValueError("TIR logic-eval requires openapi_path pointing to workflow JSON.")
            out_html = output_dir / "tir_logic_report.html"
            return [py, app_py, "logic-eval", "--input", str(wf_file), "--format", "html", "--output", str(out_html)], self.engine_dir, [out_html], None

        if action == "batch":
            bdir = _resolve_local_path(spec.parameters.get("batch_dir"))
            if not bdir or not bdir.is_dir():
                raise ValueError("TIR batch mode requires a local APK directory (batch_dir).")
            batch_out = output_dir / "tir_batch"
            return [py, app_py, "batch", "--dir", str(bdir), "--out-dir", str(batch_out), "--format", "json", "--redact"], self.engine_dir, [], None

        if action == "dynamic":
            if not spec.authorized:
                raise ValueError("TIR dynamic ADB runtime audit requires Authorization Confirmed.")
            pkg = str(spec.parameters.get("package_name") or "").strip()
            if not pkg:
                raise ValueError("TIR dynamic mode requires package_name.")
            dyn_base = output_dir / "tir_dynamic_report"
            argv = [
                py, app_py, "dynamic", "--package", pkg, "--format", "all",
                "--output", str(dyn_base.with_suffix(".html")), "--redact",
            ]
            if apk_target:
                argv.extend(["--apk", apk_target])
            return argv, self.engine_dir, [dyn_base.with_suffix(".json"), dyn_base.with_suffix(".html"), dyn_base.with_suffix(".pdf")], None

        if not apk_target:
            raise ValueError("TIR requires an Android artifact (.apk, .aab, .apks, or .xapk) or a memory dump file.")
        json_out = output_dir / "tir_report.json"
        html_out = output_dir / "tir_report.html"
        pdf_out = output_dir / "tir_report.pdf"
        sarif_out = output_dir / "tir_findings.sarif"
        targets_out = output_dir / "dynamic_targets.json"
        openapi_out = output_dir / "discovered_openapi.json"
        apiconf_out = output_dir / "draft_api_test_config.json"
        profile = str(spec.parameters.get("profile", "standard"))
        if profile not in {"quick", "standard", "deep", "regulatory"}:
            profile = "standard"
        argv = [
            py,
            app_py,
            "scan",
            "--apk",
            apk_target,
            "--profile",
            profile,
            "--format",
            "json",
            "--output",
            str(json_out),
            "--html-out",
            str(html_out),
            "--pdf-out",
            str(pdf_out),
            "--sarif-out",
            str(sarif_out),
            "--targets-output",
            str(targets_out),
            "--openapi-output",
            str(openapi_out),
            "--api-config-output",
            str(apiconf_out),
        ]
        baseline = _resolve_local_file(spec.parameters.get("baseline_path"))
        if baseline:
            argv.extend(["--baseline", str(baseline)])
        if spec.parameters.get("redact", True):
            argv.append("--redact")
        if not spec.offline_mode and spec.authorized:
            argv.append("--online-cve")
            if spec.parameters.get("verify_cloud"):
                argv.append("--verify-cloud")
            if spec.parameters.get("verify_applinks"):
                argv.append("--verify-applinks")
        return argv, self.engine_dir, [json_out, html_out, pdf_out, sarif_out], None

    async def execute(
        self,
        spec: JobExecutionSpec,
        output_dir: Path,
        cancel_event: asyncio.Event | None = None,
    ) -> AdapterExecutionResult:
        res = await super().execute(spec, output_dir, cancel_event=cancel_event)
        memdump = _resolve_local_file(spec.parameters.get("memdump_path"))
        local_apk = _resolve_local_file(spec.parameters.get("apk_path"))
        art = _first_artifact(spec, {"android_package"}, {".apk", ".aab", ".apks", ".xapk"})
        has_apk = bool(local_apk or art)
        if has_apk and memdump and res.status in {JobStatus.COMPLETED, JobStatus.FAILED}:
            from tirshield.adapters.base import run_subprocess_safe
            from tirshield.security import redact_command_args

            py, _ = self._interpreter_or_raise()
            if py:
                mem_out = output_dir / "memdump_findings.json"
                mem_cmd = [py, str(self.engine_dir / "app.py"), "memdump-scan", "--dump", str(memdump), "--output", str(mem_out), "--redact"]
                rc, out_s, err_s, dur_ms, _ = await run_subprocess_safe(
                    mem_cmd, cwd=self.engine_dir, timeout_seconds=self.settings.job_timeout_seconds, env_extra=self.extra_env(), cancel_event=cancel_event
                )
                res.duration_ms += dur_ms
                res.command_preview = f"{res.command_preview} && {redact_command_args(mem_cmd)}".strip(" &")
                if rc == 0 and mem_out.exists():
                    res.report_paths.append(str(mem_out))
                    res.findings.extend(
                        normalize_report_file(
                            self.engine_id, mem_out, engagement_id=spec.engagement_id, run_id=spec.run_id, job_id=spec.job_id
                        )
                    )
                elif err_s or out_s:
                    res.stderr_tail = tail_text(f"{res.stderr_tail}\n{err_s or out_s}".strip())
        return res


# 2. TIRweb (Web & API / GraphQL)
class TIRwebAdapter(EngineAdapter):
    engine_id = "tirweb"
    category = "Web & API / GraphQL"
    execution_mode = EngineExecutionMode.CLI_SUBPROCESS
    console_exe_names = ("tirweb",)
    setup_hint = "Run: .\\scripts\\installation\\install_windows.ps1 inside TIRweb/"

    def build_command(self, spec: JobExecutionSpec, output_dir: Path) -> tuple[list[str], Path, list[Path], str | None]:
        target = next((t for t in spec.targets if t.startswith(("http://", "https://"))), None)
        if not target and spec.parameters.get("target"):
            target = str(spec.parameters["target"]).strip()
        if not target and spec.targets:
            cand = str(spec.targets[0]).strip()
            if cand and "." in cand and " " not in cand and "@" not in cand:
                target = cand
        if target and not target.startswith(("http://", "https://")):
            target = f"https://{target.lstrip('/')}"
        if not target:
            raise ValueError("TIRweb requires a target HTTP(S) URL (e.g. https://staging.example.com).")

        py, exe = self._interpreter_or_raise()
        # Prefer python -m over .exe stubs so moved venvs never break on hardcoded script paths
        base = [str(py), "-m", "tirweb.cli"] if py else [str(exe)]
        req_checklist = str(spec.parameters.get("checklist") or "").strip()
        checklist = self.engine_dir / "rules" / req_checklist if req_checklist else self.engine_dir / "rules" / "tirweb_checklist_v1.yaml"
        if not checklist.exists():
            checklist = self.engine_dir / "rules" / "tirweb_checklist_v1.yaml"
        if not checklist.exists():
            checklist = self.engine_dir / "rules" / "tirweb_api_v1.yaml"
        html_out = output_dir / "tirweb_report.html"
        json_out = output_dir / "tirweb_report.json"
        sarif_out = output_dir / "tirweb_findings.sarif"
        csv_out = output_dir / "tirweb_findings.csv"
        mode = "safe_active" if (spec.authorized and not spec.offline_mode) else "passive"
        profile = str(spec.parameters.get("profile", "core"))
        if profile not in {"core", "bfsi_fintech", "saas_multitenant", "healthcare_pii", "ecommerce"}:
            profile = "core"
        argv = [
            *base,
            "scan",
            "--target",
            target,
            "--checklist",
            str(checklist),
            "--client",
            spec.client,
            "--profile",
            profile,
            "--mode",
            mode,
            "--out",
            str(html_out),
            "--json-out",
            str(json_out),
            "--sarif-out",
            str(sarif_out),
            "--csv-out",
            str(csv_out),
        ]
        auth_file = _resolve_local_file(spec.parameters.get("auth_file"))
        if auth_file:
            argv.extend(["--auth-file", str(auth_file)])
        sec_auth_file = _resolve_local_file(spec.parameters.get("secondary_auth_file"))
        if sec_auth_file:
            argv.extend(["--secondary-auth-file", str(sec_auth_file)])
        if spec.parameters.get("bearer_token"):
            argv.extend(["--bearer-token", str(spec.parameters["bearer_token"])])
        if spec.parameters.get("allow_active_injection") and spec.authorized and not spec.offline_mode:
            argv.append("--allow-active-injection")
        source_path = _resolve_local_path(spec.parameters.get("source_path")) or _resolve_local_path(
            spec.phase_context.get("source_dir")
        )
        if source_path:
            if source_path.is_file() and source_path.suffix.lower() == ".zip":
                extracted = safe_extract_zip(
                    source_path,
                    output_dir / "_web_src",
                    max_total_bytes=self.settings.max_extract_mb * 1024 * 1024,
                )
                argv.extend(["--source-path", str(extracted)])
            else:
                argv.extend(["--source-path", str(source_path)])

        spec_local = _resolve_local_file(spec.parameters.get("spec_path"))
        spec_art = _first_artifact(spec, {"api_spec"}, {".yaml", ".yml", ".json", ".graphql", ".gql", ".proto", ".har"})
        spec_file = spec_local if spec_local else (Path(spec_art.stored_path) if spec_art else None)
        if spec_file:
            ext = spec_file.suffix.lower()
            if ext in {".graphql", ".gql"}:
                argv.extend(["--graphql-schema", str(spec_file)])
            elif ext == ".proto":
                argv.extend(["--proto", str(spec_file)])
            elif ext == ".har":
                argv.extend(["--har", str(spec_file)])
            else:
                argv.extend(["--spec", str(spec_file)])
        return argv, self.engine_dir, [json_out, sarif_out], None

    def _split_targets(self, spec: JobExecutionSpec) -> list[str]:
        import re

        raw_param = str(spec.parameters.get("target") or "").strip()
        items: list[str] = []
        if raw_param:
            for part in re.split(r"[\r\n,;]+", raw_param):
                tok = part.strip()
                if tok:
                    items.append(tok if tok.startswith(("http://", "https://")) else f"https://{tok.lstrip('/')}")
        for t in spec.targets:
            tok = str(t).strip()
            if not tok or "@" in tok:
                continue
            norm = tok if tok.startswith(("http://", "https://")) else f"https://{tok.lstrip('/')}"
            if norm not in items:
                items.append(norm)
        return items

    async def execute(
        self,
        spec: JobExecutionSpec,
        output_dir: Path,
        cancel_event: asyncio.Event | None = None,
    ) -> AdapterExecutionResult:
        targets = self._split_targets(spec)
        if len(targets) <= 1:
            return await super().execute(spec, output_dir, cancel_event=cancel_event)

        # Multi-host scan: keep each origin's scan & evidence strictly isolated in site_N/
        output_dir.mkdir(parents=True, exist_ok=True)
        all_findings = []
        all_paths: list[str] = []
        previews: list[str] = []
        stdout_parts: list[str] = []
        stderr_parts: list[str] = []
        total_ms = 0
        any_ok = False
        any_fail = False
        last_rc = 0
        for idx, host_url in enumerate(targets, start=1):
            sub_spec = spec.model_copy(
                update={
                    "targets": [host_url],
                    "parameters": {**spec.parameters, "target": host_url},
                }
            )
            sub_out = output_dir / f"site_{idx}"
            res = await super().execute(sub_spec, sub_out, cancel_event=cancel_event)
            total_ms += res.duration_ms
            last_rc = res.exit_code if res.exit_code is not None else last_rc
            if res.command_preview:
                previews.append(res.command_preview)
            if res.stdout_tail:
                stdout_parts.append(f"[{host_url}]\n{res.stdout_tail}")
            if res.stderr_tail:
                stderr_parts.append(f"[{host_url}]\n{res.stderr_tail}")
            all_paths.extend(res.report_paths)
            all_findings.extend(res.findings)
            if res.status == JobStatus.COMPLETED:
                any_ok = True
            else:
                any_fail = True
            if res.status == JobStatus.CANCELLED:
                break

        status = JobStatus.COMPLETED if (any_ok and not any_fail) else (JobStatus.COMPLETED if any_ok else JobStatus.FAILED)
        return AdapterExecutionResult(
            status=status,
            worker_node="local",
            command_preview=" && ".join(previews),
            exit_code=last_rc,
            duration_ms=total_ms,
            stdout_tail=tail_text("\n\n".join(stdout_parts)),
            stderr_tail=tail_text("\n\n".join(stderr_parts)),
            report_paths=all_paths,
            findings=all_findings,
            error_message="" if not any_fail else f"Completed {len(targets)} host(s) with partial errors; inspect Diagnostics.",
        )


# 3. TIRiOS (iOS IPA) — supports local cross-platform SAST OR remote macOS worker node dispatch!
class TIRiOSAdapter(EngineAdapter):
    engine_id = "tir_ios"
    category = "Mobile (iOS)"
    execution_mode = EngineExecutionMode.HYBRID
    console_exe_names = ("tir-ios",)
    supports_remote_worker = True
    setup_hint = "Run: python -m venv .venv; .\\.venv\\Scripts\\pip install -e '.[dev]' inside TIRiOS/ (or set TIRSHIELD_MACOS_WORKER_URL)."

    def doctor(self) -> EngineHealth:
        base = super().doctor()
        if self.settings.macos_worker_url:
            ok, msg = _http_health_sync(
                f"{self.settings.macos_worker_url}/health",
                expected_key="worker",
                expected_value="macos-tir-ios",
            )
            if ok:
                base.status = EngineStatus.REMOTE_READY
                base.available = True
                base.worker_mode = "remote_macos"
                base.service_url = self.settings.macos_worker_url
                base.details = f"macOS worker reachable ({msg}); local SAST also {'ready' if base.interpreter_path else 'not configured'}."
                base.remediation = None
            else:
                base.details += f" | Configured macOS worker unreachable ({msg})."
        return base

    def build_command(self, spec: JobExecutionSpec, output_dir: Path) -> tuple[list[str], Path, list[Path], str | None]:
        local_ipa = _resolve_local_file(spec.parameters.get("ipa_path"))
        art = _first_artifact(spec, {"ios_package"}, {".ipa"})
        ipa_target = str(local_ipa) if local_ipa else (art.stored_path if art else None)
        if not ipa_target:
            raise ValueError("TIRiOS requires an iOS .ipa artifact path or upload.")
        py, exe = self._interpreter_or_raise()
        base = [str(py), "-m", "tir_ios.cli"] if py else [str(exe)]
        json_out = output_dir / "tir_ios_sast.json"
        html_out = output_dir / "tir_ios_sast.html"
        pdf_out = output_dir / "tir_ios_sast.pdf"
        argv = [*base, "scan", ipa_target, "-o", str(json_out), "--html", str(html_out), "--pdf", str(pdf_out)]
        return argv, self.engine_dir, [json_out, html_out, pdf_out], None

    async def execute(
        self,
        spec: JobExecutionSpec,
        output_dir: Path,
        cancel_event: asyncio.Event | None = None,
    ) -> AdapterExecutionResult:
        # Optional dispatch to macOS worker node when configured (or explicitly requested)
        use_remote = bool(self.settings.macos_worker_url) and (
            spec.parameters.get("worker_mode") == "remote_macos" or not super().doctor().available
        )
        if use_remote:
            return await self._dispatch_remote_macos(spec, output_dir)
        return await super().execute(spec, output_dir, cancel_event=cancel_event)

    async def _dispatch_remote_macos(self, spec: JobExecutionSpec, output_dir: Path) -> AdapterExecutionResult:
        output_dir.mkdir(parents=True, exist_ok=True)
        art = _first_artifact(spec, {"ios_package"}, {".ipa"})
        if not art:
            return AdapterExecutionResult(
                status=JobStatus.SKIPPED,
                worker_node="remote_macos",
                error_message="TIRiOS remote macOS dispatch requires an iOS .ipa artifact.",
            )
        ipa_path = Path(art.stored_path)
        headers: dict[str, str] = {}
        if self.settings.macos_worker_token:
            headers["Authorization"] = f"Bearer {self.settings.macos_worker_token}"
        start = time.monotonic()
        url = f"{self.settings.macos_worker_url}/api/v1/tir-ios/scan"
        try:
            async with httpx.AsyncClient(timeout=self.settings.job_timeout_seconds, trust_env=False) as client:
                with ipa_path.open("rb") as fh:
                    files = {"artifact": (art.original_name, fh, "application/octet-stream")}
                    data = {
                        "engagement_id": spec.engagement_id,
                        "job_id": spec.job_id,
                        "mode": str(spec.parameters.get("mode", "sast")),
                    }
                    resp = await client.post(url, headers=headers, files=files, data=data)
            duration_ms = int((time.monotonic() - start) * 1000)
            if resp.status_code >= 400:
                return AdapterExecutionResult(
                    status=JobStatus.FAILED,
                    worker_node="remote_macos",
                    command_preview=f"POST {url} (artifact={art.original_name}, sha256={art.sha256[:12]})",
                    exit_code=resp.status_code,
                    duration_ms=duration_ms,
                    error_message=redact_secrets(resp.text[:1000]),
                )
            body = resp.json()
            report_data = body.get("report") or body
            out_json = output_dir / "tir_ios_remote.json"
            out_json.write_text(json.dumps(report_data, indent=2), encoding="utf-8")
            findings = normalize_payload(
                self.engine_id,
                report_data,
                engagement_id=spec.engagement_id,
                run_id=spec.run_id,
                job_id=spec.job_id,
                raw_source_file=str(out_json),
            )
            return AdapterExecutionResult(
                status=JobStatus.COMPLETED,
                worker_node="remote_macos",
                command_preview=f"POST {url} (artifact={art.original_name})",
                exit_code=0,
                duration_ms=duration_ms,
                stdout_tail=f"Dispatched to macOS worker; received {len(findings)} findings.",
                report_paths=[str(out_json)],
                findings=findings,
            )
        except Exception as exc:
            duration_ms = int((time.monotonic() - start) * 1000)
            return AdapterExecutionResult(
                status=JobStatus.FAILED,
                worker_node="remote_macos",
                command_preview=f"POST {url}",
                duration_ms=duration_ms,
                error_message=f"macOS worker dispatch failed: {redact_secrets(str(exc))}",
            )


# 4. TIRwifi (Wi-Fi & Bluetooth)
class TIRwifiAdapter(EngineAdapter):
    engine_id = "tirwifi"
    category = "Wireless (Wi-Fi & BLE)"
    execution_mode = EngineExecutionMode.CLI_SUBPROCESS
    console_exe_names = ("tirwifi",)
    setup_hint = "Rebuild .venv inside TIRwifi/ and run pip install -e ."

    def build_command(self, spec: JobExecutionSpec, output_dir: Path) -> tuple[list[str], Path, list[Path], str | None]:
        py, exe = self._interpreter_or_raise()
        base = [str(py), "-m", "tirwifi.cli"] if py else [str(exe)]
        action = str(spec.parameters.get("action", "auto" if spec.authorized else "preflight"))
        if action == "profile_drift":
            prof_local = _resolve_local_file(spec.parameters.get("profile_file"))
            prof_art = _first_artifact(spec, {"generic_artifact", "structured_config"}, {".json"})
            prof_path = str(prof_local) if prof_local else (prof_art.stored_path if prof_art else None)
            if not prof_path:
                raise ValueError("TIRwifi profile drift audit requires a wireless controller JSON export (e.g. nuclias_profiles.json).")
            out_json = output_dir / "tirwifi_profile_drift.json"
            argv = [*base, "profile-drift", "--file", prof_path, "--output", str(out_json)]
            return argv, self.engine_dir, [out_json], None
        if action == "preflight":
            argv = [*base, "preflight"]
        else:
            argv = [*base, "auto", "--output-dir", str(output_dir)]
        return argv, self.engine_dir, [], None


# 5. TIRtcp (Thick Client / TIRnet / TIRad)
class TIRtcpAdapter(EngineAdapter):
    engine_id = "tirtcp"
    category = "Thick Client & AD/Net"
    execution_mode = EngineExecutionMode.CLI_SUBPROCESS
    console_exe_names = ("tirtcp",)
    setup_hint = "Run: python -m venv .venv; .\\.venv\\Scripts\\pip install -r requirements.txt inside TIRtcp/"

    def build_command(self, spec: JobExecutionSpec, output_dir: Path) -> tuple[list[str], Path, list[Path], str | None]:
        local_target = _resolve_local_path(spec.parameters.get("target_path"))
        art = _first_artifact(spec, {"thick_client_artifact", "thick_client_snapshot"}, {".exe", ".dll", ".msi", ".asar", ".pcap", ".pcapng", ".dmp"})
        if not local_target and not art and not spec.targets:
            raise ValueError("TIRtcp requires a thick-client artifact (.exe/.dll/.asar/.pcap), folder path, or snapshot JSON.")
        py, exe = self._interpreter_or_raise()
        base = [str(py), "-m", "analyzer.tirtcp"] if py else [str(exe)]
        target_path = str(local_target) if local_target else (art.stored_path if art else spec.targets[0])
        compliance = str(spec.parameters.get("compliance", "general"))
        if compliance not in {"general", "bfsi"}:
            compliance = "general"
        argv = [
            *base,
            "--target",
            target_path,
            "--compliance",
            compliance,
            "--engagement-id",
            spec.engagement_id,
            "--output",
            str(output_dir),
        ]
        pcap_local = _resolve_local_file(spec.parameters.get("pcap_path"))
        if pcap_local:
            argv.extend(["--pcap", str(pcap_local)])
        elif art and art.extension.lower() in {".pcap", ".pcapng"}:
            argv.extend(["--pcap", art.stored_path])
        if spec.offline_mode or not spec.authorized:
            argv.append("--no-active-probe")
        if spec.authorized:
            argv.append("--authorized")
        return argv, self.engine_dir, [], None


# 6. TIRllm (LLM Security Testing)
class TIRllmAdapter(EngineAdapter):
    engine_id = "tirllm"
    category = "AI / LLM Security"
    execution_mode = EngineExecutionMode.CLI_SUBPROCESS
    console_exe_names = ("tirllm",)
    setup_hint = "Run: python -m venv .venv; .\\.venv\\Scripts\\pip install -e '.[dev]' inside TIRllm/"

    def extra_env(self) -> dict[str, str]:
        import os

        src_dir = str(self.engine_dir / "src")
        existing = os.environ.get("PYTHONPATH", "")
        return {"PYTHONPATH": f"{src_dir}{os.pathsep}{existing}" if existing else src_dir}

    def build_command(self, spec: JobExecutionSpec, output_dir: Path) -> tuple[list[str], Path, list[Path], str | None]:
        py, exe = self._interpreter_or_raise()
        base = [str(py), "-m", "tirllm.cli.main"] if py else [str(exe)]
        local_manifest = _resolve_local_file(spec.parameters.get("manifest_path"))
        manifest_art = _first_artifact(spec, {"llm_manifest"}, {".yaml", ".yml", ".json"})
        target_url = str(spec.parameters.get("target") or "").strip() or next(
            (t for t in spec.targets if t.startswith(("http://", "https://"))), ""
        )
        profile = str(spec.parameters.get("profile", "quick"))
        if profile not in {"quick", "standard", "full"}:
            profile = "quick"
        argv = [*base, "scan", "--engagement-id", spec.engagement_id, "--profile", profile]
        if local_manifest:
            argv.extend(["--manifest", str(local_manifest)])
        elif manifest_art:
            argv.extend(["--manifest", manifest_art.stored_path])
        elif spec.offline_mode:
            variant = str(spec.parameters.get("lab_variant", "insecure"))
            fname = "target_manifest_secure.yaml" if variant == "secure" else "target_manifest_insecure.yaml"
            sample_manifest = self.engine_dir / "examples" / fname
            if sample_manifest.exists():
                argv.extend(["--manifest", str(sample_manifest)])
            else:
                raise ValueError("TIRllm offline scan requires an uploaded target manifest YAML/JSON.")
        elif target_url:
            argv.extend(["--target", target_url])
        else:
            raise ValueError("TIRllm requires a target manifest YAML/JSON or LLM endpoint URL.")
        if spec.authorized:
            argv.append("--approve")
        return argv, self.engine_dir, [], None


# 7. TIRdb (Database Pentesting)
class TIRdbAdapter(EngineAdapter):
    engine_id = "tirdb"
    category = "Database Security"
    execution_mode = EngineExecutionMode.CLI_SUBPROCESS
    console_exe_names = ("tirdb",)
    setup_hint = "Run: python -m venv .venv; .\\.venv\\Scripts\\pip install --no-build-isolation --no-deps -e . inside TIRdb/"

    def build_command(self, spec: JobExecutionSpec, output_dir: Path) -> tuple[list[str], Path, list[Path], str | None]:
        py, exe = self._interpreter_or_raise()
        base = [str(py), "-m", "tirdb.cli"] if py else [str(exe)]
        param_target = str(spec.parameters.get("target") or "").strip().strip('"')
        db_art = _first_artifact(spec, {"database_file"}, {".sqlite", ".sqlite3", ".db"})
        target = param_target or (db_art.stored_path if db_art else (spec.targets[0] if spec.targets else None))
        if not target:
            raise ValueError("TIRdb requires a SQLite file path/upload or database host/URI target.")
        is_sqlite_file = target.lower().endswith((".sqlite", ".sqlite3", ".db"))
        db_type = "sqlite" if (db_art or is_sqlite_file) else str(spec.parameters.get("database", "postgresql"))
        argv = [
            *base,
            "assess",
            "--target",
            target,
            "--database",
            db_type,
            "--engagement-id",
            spec.engagement_id,
        ]
        stdin_secret: str | None = None
        if spec.parameters.get("username"):
            argv.extend(["--username", str(spec.parameters["username"])])
        if spec.parameters.get("password"):
            argv.append("--password-stdin")
            stdin_secret = str(spec.parameters["password"])
        return argv, self.engine_dir, [], stdin_secret


# 8. TIRcloud (Cloud Security Posture) — HTTP FastAPI microservice adapter
class TIRcloudAdapter(EngineAdapter):
    engine_id = "tircloud"
    category = "Cloud & IAM Posture"
    execution_mode = EngineExecutionMode.HTTP_SERVICE
    setup_hint = (
        "Install backend deps in TIRcloud/.venv (pip install -r backend\\requirements.txt "
        "azure-mgmt-network azure-mgmt-storage google-cloud-compute google-cloud-storage reportlab) "
        "and run scripts\\start_tircloud.ps1 (default http://127.0.0.1:8010)."
    )

    def doctor(self) -> EngineHealth:
        eng_dir = self.engine_dir
        url = self.settings.tircloud_url
        ok, msg = _http_health_sync(f"{url}/health", expected_key="service", expected_value="tircloud")
        py, exe, venv_status, venv_detail = self.resolve_runtime()
        if ok:
            return EngineHealth(
                engine_id=self.engine_id,
                display_name=self.display_name,
                category=self.category,
                execution_mode=self.execution_mode,
                status=EngineStatus.READY,
                available=True,
                directory_exists=eng_dir.exists(),
                directory_path=str(eng_dir),
                interpreter_path=py,
                executable_path=exe,
                service_url=url,
                worker_mode="local_http",
                supports_offline=True,
                details=f"TIRcloud API reachable at {url} ({msg}).",
            )
        status = EngineStatus.OFFLINE_SERVICE if eng_dir.exists() else EngineStatus.MISSING_DIR
        if venv_status == EngineStatus.MISSING_VENV:
            status = EngineStatus.MISSING_VENV
        return EngineHealth(
            engine_id=self.engine_id,
            display_name=self.display_name,
            category=self.category,
            execution_mode=self.execution_mode,
            status=status,
            available=False,
            directory_exists=eng_dir.exists(),
            directory_path=str(eng_dir),
            interpreter_path=py,
            service_url=url,
            worker_mode="local_http",
            supports_offline=True,
            details=f"TIRcloud API unreachable at {url} ({msg}). {venv_detail}",
            remediation=self.setup_hint,
        )

    def build_command(self, spec: JobExecutionSpec, output_dir: Path) -> tuple[list[str], Path, list[Path], str | None]:
        raise NotImplementedError("TIRcloud executes over HTTP service API.")

    async def execute(
        self,
        spec: JobExecutionSpec,
        output_dir: Path,
        cancel_event: asyncio.Event | None = None,
    ) -> AdapterExecutionResult:
        output_dir.mkdir(parents=True, exist_ok=True)
        url = self.settings.tircloud_url
        headers: dict[str, str] = {}
        if self.settings.tircloud_api_key:
            headers["X-API-Key"] = self.settings.tircloud_api_key
        start = time.monotonic()
        try:
            async with httpx.AsyncClient(timeout=min(60, self.settings.job_timeout_seconds), trust_env=False) as client:
                health = await client.get(f"{url}/health")
                if health.status_code >= 400:
                    return AdapterExecutionResult(
                        status=JobStatus.UNAVAILABLE,
                        worker_node="local_http",
                        error_message=f"TIRcloud API unhealthy at {url} (HTTP {health.status_code}).",
                    )
                runs_resp = await client.get(f"{url}/api/v1/assessments/runs", headers=headers)
                duration_ms = int((time.monotonic() - start) * 1000)
                if runs_resp.status_code == 401 or runs_resp.status_code == 403:
                    return AdapterExecutionResult(
                        status=JobStatus.FAILED,
                        worker_node="local_http",
                        command_preview=f"GET {url}/api/v1/assessments/runs",
                        exit_code=runs_resp.status_code,
                        duration_ms=duration_ms,
                        error_message="TIRcloud API rejected credentials. Set TIRSHIELD_TIRCLOUD_API_KEY.",
                    )
                runs_resp.raise_for_status()
                runs_data = runs_resp.json()
                findings_payload: list[dict[str, Any]] = []
                if isinstance(runs_data, list) and runs_data:
                    latest_id = runs_data[0].get("run_id") or runs_data[0].get("id")
                    if latest_id:
                        detail = await client.get(f"{url}/api/v1/assessments/runs/{latest_id}", headers=headers)
                        if detail.status_code == 200:
                            findings_payload = detail.json().get("findings") or []
                out_json = output_dir / "tircloud_runs.json"
                out_json.write_text(json.dumps({"runs": runs_data, "findings": findings_payload}, indent=2), encoding="utf-8")
                findings = normalize_payload(
                    self.engine_id,
                    findings_payload,
                    engagement_id=spec.engagement_id,
                    run_id=spec.run_id,
                    job_id=spec.job_id,
                    raw_source_file=str(out_json),
                )
                return AdapterExecutionResult(
                    status=JobStatus.COMPLETED,
                    worker_node="local_http",
                    command_preview=f"GET {url}/api/v1/assessments/runs",
                    exit_code=200,
                    duration_ms=duration_ms,
                    stdout_tail=f"Synced {len(findings)} cloud posture findings from TIRcloud API ({len(runs_data) if isinstance(runs_data, list) else 0} run(s)).",
                    report_paths=[str(out_json)],
                    findings=findings,
                )
        except Exception as exc:
            duration_ms = int((time.monotonic() - start) * 1000)
            return AdapterExecutionResult(
                status=JobStatus.UNAVAILABLE,
                worker_node="local_http",
                command_preview=f"GET {url}/health",
                duration_ms=duration_ms,
                error_message=f"TIRcloud API unreachable at {url}: {redact_secrets(str(exc))}. {self.setup_hint}",
            )


# 9. TIRscr (Source Code Review / SAST / SCA / Secrets)
class TIRscrAdapter(EngineAdapter):
    engine_id = "tirscr"
    category = "Source Code (SAST/SCA/Secrets)"
    execution_mode = EngineExecutionMode.CLI_SUBPROCESS
    setup_hint = "Run: python -m venv .venv; .\\.venv\\Scripts\\pip install -r requirements.txt inside TIRscr/"

    def build_command(self, spec: JobExecutionSpec, output_dir: Path) -> tuple[list[str], Path, list[Path], str | None]:
        py, _ = self._interpreter_or_raise()
        if not py:
            raise ValueError("TIRscr isolated Python interpreter not found.")
        target_dir: Path | None = None
        local_param = _resolve_local_path(spec.parameters.get("target_dir"))
        zip_art = _first_artifact(spec, {"source_archive"}, {".zip"})
        if local_param:
            if local_param.is_dir():
                target_dir = local_param
            elif local_param.suffix.lower() == ".zip":
                import re as _re
                from tirshield.security import sanitize_filename

                raw_stem = _re.sub(r"^ART-[A-Fa-f0-9]{8}_", "", local_param.stem)
                clean_stem = sanitize_filename(raw_stem, "source_archive")
                target_dir = safe_extract_zip(
                    local_param,
                    output_dir / clean_stem,
                    max_total_bytes=self.settings.max_extract_mb * 1024 * 1024,
                )
            else:
                src_dir = output_dir / "_src_single"
                src_dir.mkdir(parents=True, exist_ok=True)
                (src_dir / local_param.name).write_bytes(local_param.read_bytes())
                target_dir = src_dir
        elif zip_art:
            import re as _re
            from tirshield.security import sanitize_filename

            raw_stem = _re.sub(r"^ART-[A-Fa-f0-9]{8}_", "", Path(zip_art.original_name).stem)
            clean_stem = sanitize_filename(raw_stem, "source_archive")
            extract_dest = output_dir / clean_stem
            target_dir = safe_extract_zip(
                Path(zip_art.stored_path),
                extract_dest,
                max_total_bytes=self.settings.max_extract_mb * 1024 * 1024,
            )
        else:
            src_art = _first_artifact(spec, {"source_file"})
            if src_art:
                src_dir = output_dir / "_src_single"
                src_dir.mkdir(parents=True, exist_ok=True)
                dest = src_dir / src_art.original_name
                dest.write_bytes(Path(src_art.stored_path).read_bytes())
                target_dir = src_dir
        if not target_dir:
            raise ValueError("TIRscr requires a local source folder path, uploaded .zip, or source file.")
        scan_out = output_dir / "tirscr_out"
        scan_out.mkdir(parents=True, exist_ok=True)
        report_mode = str(spec.parameters.get("report_mode", "technical"))
        if report_mode not in {"technical", "executive"}:
            report_mode = "technical"
        argv = [
            py,
            str(self.engine_dir / "scripts" / "tirscr_cli.py"),
            "scan",
            str(target_dir),
            "--out",
            str(scan_out),
            "--report-mode",
            report_mode,
            "--client",
            spec.client,
        ]
        baseline = _resolve_local_file(spec.parameters.get("baseline_path"))
        if baseline:
            argv.extend(["--baseline", str(baseline)])
        if not spec.offline_mode:
            argv.append("--online")
        return argv, self.engine_dir, [scan_out / "tirscr_report.json"], None

    def _collect_report_files(self, output_dir: Path, expected: list[Path]) -> list[Path]:
        files = super()._collect_report_files(output_dir, expected)
        nested = output_dir / "tirscr_out"
        if nested.exists():
            seen = {p.resolve() for p in files}
            for p in sorted(nested.iterdir()):
                if p.is_file() and p.resolve() not in seen:
                    files.append(p.resolve())
        return files


# 10. staarken-ai (AAI — Generative AI / Ollama-based Agentic Orchestrator + Offline Triage Fallback)
class StaarkenAIAdapter(EngineAdapter):
    engine_id = "staarken_ai"
    category = "AI Triage & Copilot"
    execution_mode = EngineExecutionMode.HTTP_SERVICE
    supports_offline = True
    setup_hint = "Start staarken-ai (http://127.0.0.1:8000) or local Ollama (http://127.0.0.1:11434). Deterministic offline triage fallback stays active automatically."

    def doctor(self) -> EngineHealth:
        eng_dir = self.engine_dir
        py, _, _, _ = self.resolve_runtime()
        sa_ok, sa_msg = _http_health_sync(f"{self.settings.staarken_ai_url}/api/health", expected_key="ollama")
        ol_ok, ol_msg = _http_health_sync(f"{self.settings.ollama_url}/api/tags", expected_key="models")
        if sa_ok:
            status = EngineStatus.READY
            detail = f"staarken-ai API online ({sa_msg}); Ollama: {'online' if ol_ok else 'offline'}."
        elif ol_ok:
            status = EngineStatus.READY
            detail = f"Direct local Ollama online at {self.settings.ollama_url} ({self.settings.ollama_model}); staarken-ai UI API offline."
        else:
            # Always usable offline via deterministic clean-room synthesis fallback
            status = EngineStatus.DEGRADED
            detail = f"staarken-ai ({sa_msg}) & Ollama ({ol_msg}) unreachable; clean-room deterministic offline triage active."
        return EngineHealth(
            engine_id=self.engine_id,
            display_name=self.display_name,
            category=self.category,
            execution_mode=self.execution_mode,
            status=status,
            available=True,
            directory_exists=eng_dir.exists(),
            directory_path=str(eng_dir),
            interpreter_path=py,
            service_url=self.settings.staarken_ai_url if sa_ok else self.settings.ollama_url,
            worker_mode="local_ai",
            supports_offline=True,
            details=detail,
            remediation=None if (sa_ok or ol_ok) else self.setup_hint,
        )

    def build_command(self, spec: JobExecutionSpec, output_dir: Path) -> tuple[list[str], Path, list[Path], str | None]:
        raise NotImplementedError("staarken-ai executes via local HTTP/Ollama with deterministic offline fallback.")

    async def execute(
        self,
        spec: JobExecutionSpec,
        output_dir: Path,
        cancel_event: asyncio.Event | None = None,
    ) -> AdapterExecutionResult:
        output_dir.mkdir(parents=True, exist_ok=True)
        start = time.monotonic()
        prompt_text = self._build_triage_prompt(spec)

        # 1. Try local staarken-ai FastAPI service
        summary, provider = await self._try_staarken_ai(prompt_text)
        # 2. Fallback to direct local Ollama loopback (honors optional per-run model override)
        if not summary:
            model_override = str(spec.parameters.get("model") or "").strip() or None
            summary, provider = await self._try_ollama(prompt_text, model_override=model_override)
        # 3. Clean-room deterministic offline fallback (never calls external SaaS!)
        if not summary:
            summary = self._deterministic_triage(spec)
            provider = "offline-deterministic-fallback"

        duration_ms = int((time.monotonic() - start) * 1000)
        summary = redact_secrets(summary)
        out_md = output_dir / "aai_triage_summary.md"
        out_md.write_text(summary, encoding="utf-8")
        return AdapterExecutionResult(
            status=JobStatus.COMPLETED,
            worker_node=provider,
            command_preview=f"AAI Triage via {provider}",
            exit_code=0,
            duration_ms=duration_ms,
            stdout_tail=summary[:1200],
            report_paths=[str(out_md)],
            summary_text=summary,
            metadata={"provider": provider},
        )

    def _build_triage_prompt(self, spec: JobExecutionSpec) -> str:
        findings = spec.prior_findings[:30]
        dns_issues = [
            j for j in spec.prior_jobs
            if any(k in f"{j.get('error_message', '')} {j.get('stdout_tail', '')}".lower() for k in ("getaddrinfo failed", "could not resolve", "unreachable"))
        ]
        incomplete = [
            j for j in spec.prior_jobs if str(j.get("status", "")).lower() not in {"completed", "running", "queued"}
        ]
        skipped_artifact = [j for j in incomplete if str(j.get("status", "")).lower() == "skipped"]
        failed_or_unavail = [j for j in incomplete if str(j.get("status", "")).lower() != "skipped"]

        focus = str(spec.parameters.get("focus_prompt") or spec.prompt or "").strip()
        lines = [
            "You are a senior penetration tester authoring the synchronized executive narrative for a unified HTML & PDF security report.",
            "STRICT RULES:",
            "1. Do NOT give generic filler advice (no 'employee education', no boilerplate checklists).",
            "2. Highlight REAL findings with their actual technical evidence (e.g., BSSID, endpoint, file, CWE, asset).",
            "3. Explain how findings correlate across the executed workflow phases and tools.",
            "4. Distinguish clearly between: (a) observed findings, (b) target DNS/typo/reachability errors, and (c) tools skipped due to missing inputs.",
            "5. Never claim the target is clean or secure if DNS failed or any selected engine failed/was unavailable.",
            "6. Output exactly 4 concise Markdown sections: '### Executive Verdict', '### Cross-Tool Correlation', '### Key Findings', and '### Prioritized Remediation Roadmap' (max 4 bullets each).",
            f"Engagement: {spec.engagement_id} | Client: {spec.client} | Mode: {'Offline' if spec.offline_mode else 'Online'}",
            f"Analysis Focus: {redact_secrets(focus[:400])}",
        ]
        if spec.workflow_plan and spec.workflow_plan.get("phases"):
            ph_summary = " -> ".join(
                f"{ph.get('short')}: {', '.join(e.get('name', '') for e in ph.get('engines', []))}"
                for ph in spec.workflow_plan["phases"]
            )
            lines.append(f"Synchronized Workflow Executed: {ph_summary}")
        if spec.phase_context:
            handoff_notes = spec.phase_context.get("handoff_log") or []
            if handoff_notes:
                lines.append("Cross-Engine Hand-offs: " + "; ".join(str(x) for x in handoff_notes[:6]))
        if dns_issues:
            lines.append("ALERT: One or more engines hit DNS/network resolution failures (check for domain typo or offline mode).")
        if failed_or_unavail:
            lines.append("Engines unavailable/failed:")
            for j in failed_or_unavail:
                lines.append(f"- {j.get('engine_id')}: {j.get('status')} | {str(j.get('error_message') or '')[:180]}")
        if skipped_artifact:
            lines.append(
                "Engines skipped (no matching artifact/target supplied): "
                + ", ".join(str(j.get("engine_id")) for j in skipped_artifact)
            )
        lines.append(f"Findings ({len(spec.prior_findings)} total):")
        for f in findings:
            cwes = ",".join(f.get("cwe_ids") or [])
            ev = redact_secrets(str(f.get("evidence") or "")).replace("\n", " ")[:180]
            lines.append(
                f"- [{f.get('severity')}] {f.get('engine_id')}: {f.get('title')} "
                f"| asset={f.get('asset', '')} | loc={f.get('location', '')} "
                f"{'| cwe=' + cwes if cwes else ''} | evidence={ev}"
            )
        return "\n".join(lines)

    async def _try_staarken_ai(self, prompt_text: str) -> tuple[str | None, str]:
        url = f"{self.settings.staarken_ai_url}/api/chat"
        try:
            async with httpx.AsyncClient(timeout=45.0, trust_env=False) as client:
                resp = await client.post(url, json={"message": prompt_text})
                if resp.status_code == 200:
                    data = resp.json()
                    text = data.get("response") or data.get("answer") or data.get("content")
                    if text:
                        return str(text), "staarken-ai"
        except Exception:
            pass
        return None, ""

    async def _try_ollama(self, prompt_text: str, model_override: str | None = None) -> tuple[str | None, str]:
        url = f"{self.settings.ollama_url}/api/chat"
        model_name = model_override or self.settings.ollama_model
        try:
            async with httpx.AsyncClient(timeout=60.0, trust_env=False) as client:
                resp = await client.post(
                    url,
                    json={
                        "model": model_name,
                        "stream": False,
                        "messages": [{"role": "user", "content": prompt_text}],
                    },
                )
                if resp.status_code == 200:
                    data = resp.json()
                    content = ((data.get("message") or {}).get("content")) or data.get("response")
                    if content:
                        return str(content), f"ollama:{model_name}"
        except Exception:
            pass
        return None, ""

    def _deterministic_triage(self, spec: JobExecutionSpec) -> str:
        findings = spec.prior_findings
        incomplete = [
            j for j in spec.prior_jobs if str(j.get("status", "")).lower() not in {"completed"}
        ]
        if not findings:
            lines = [f"**Offline Triage Summary ({spec.engagement_id})**", ""]
            if incomplete:
                lines.append("**Coverage Status: INCOMPLETE** — the following engines did not produce results:")
                for j in incomplete:
                    lines.append(f"- `{j.get('engine_id')}`: **{j.get('status')}** — {j.get('error_message') or 'no output'}")
                lines.append("")
                lines.append("Resolve the engine health items above in the System drawer and re-run before drawing any security conclusion.")
            else:
                lines.append(
                    "No findings were produced by the completed engines in this run. "
                    "Verify target reachability and artifact scope before treating the target as clear."
                )
            return "\n".join(lines)
        counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
        by_engine: dict[str, int] = {}
        cwe_counts: dict[str, int] = {}
        for f in findings:
            sev = str(f.get("severity") or "Info")
            counts[sev] = counts.get(sev, 0) + 1
            eng = str(f.get("engine_id") or "unknown")
            by_engine[eng] = by_engine.get(eng, 0) + 1
            for cwe in f.get("cwe_ids") or []:
                cwe_counts[cwe] = cwe_counts.get(cwe, 0) + 1

        top = sorted(
            findings,
            key=lambda x: -SEVERITY_RANK.get(str(x.get("severity") or "Info"), 0),
        )[:5]
        engine_line = ", ".join(f"{k}: {v}" for k, v in sorted(by_engine.items()))
        lines = [
            f"**Offline Triage Summary ({spec.engagement_id})**",
            "",
            f"- **Total Findings:** {len(findings)} "
            f"(Critical: {counts['Critical']}, High: {counts['High']}, Medium: {counts['Medium']}, Low: {counts['Low']}, Info: {counts['Info']})",
            f"- **Engine Coverage:** {engine_line}",
        ]
        if cwe_counts:
            top_cwes = ", ".join(f"{k} ({v})" for k, v in sorted(cwe_counts.items(), key=lambda kv: -kv[1])[:5])
            lines.append(f"- **Recurring Weakness Classes:** {top_cwes}")
        lines.append("")
        lines.append("**Top Priority Items**")
        for idx, item in enumerate(top, start=1):
            lines.append(f"{idx}. **[{item.get('severity')}]** {item.get('title')} (`{item.get('engine_id')}`)")
        lines.append("")
        lines.append("_Generated offline using clean-room deterministic rules (local Ollama / staarken-ai not reachable)._")
        return "\n".join(lines)


# 11. SIIG (Information Gathering / OSINT)
class SIIGAdapter(EngineAdapter):
    engine_id = "siig"
    category = "OSINT / Recon"
    execution_mode = EngineExecutionMode.CLI_SUBPROCESS
    console_exe_names = ("siig",)
    setup_hint = "Rebuild .venv inside SIIG/ and run pip install -e '.[dev]'"

    def _resolve_domain(self, spec: JobExecutionSpec) -> str:
        doms = spec.parameters.get("domains")
        if isinstance(doms, list) and doms:
            return str(doms[0]).strip()
        if spec.parameters.get("domain"):
            return str(spec.parameters["domain"]).strip()
        for t in spec.targets:
            tok = str(t).strip()
            if tok and "@" not in tok and "." in tok:
                return tok.replace("https://", "").replace("http://", "").split("/")[0]
        return ""

    def build_command(self, spec: JobExecutionSpec, output_dir: Path) -> tuple[list[str], Path, list[Path], str | None]:
        py, exe = self._interpreter_or_raise()
        base = [str(py), "-m", "siig.cli"] if py else [str(exe)]
        argv = [*base, "scan", "--output-dir", str(output_dir), "--format", "both", "--quiet"]
        has_target = False
        for key, flag in (
            ("domains", "--domain"),
            ("emails", "--email"),
            ("phones", "--phone"),
        ):
            vals = spec.parameters.get(key)
            if isinstance(vals, list) and vals:
                argv.extend([flag, str(vals[0])])
                has_target = True
        for key, flag in (
            ("domain", "--domain"),
            ("email", "--email"),
            ("phone", "--phone"),
            ("cin", "--cin"),
            ("gstin", "--gstin"),
            ("company_name", "--company"),
            ("username", "--username"),
            ("profile_url", "--profile-url"),
        ):
            val = spec.parameters.get(key)
            if val and flag not in argv:
                argv.extend([flag, str(val).strip()])
                has_target = True
        if spec.parameters.get("max_pivot_hops") not in (None, ""):
            argv.extend(["--max-pivot-hops", str(spec.parameters["max_pivot_hops"]).strip()])
        if spec.parameters.get("opsec_hash_only"):
            argv.append("--opsec-hash-only")
        if spec.parameters.get("redact"):
            argv.append("--redact")
        if not has_target and spec.targets:
            t = spec.targets[0]
            if "@" in t:
                argv.extend(["--email", t])
            elif any(ch.isdigit() for ch in t) and "." not in t:
                argv.extend(["--phone", t])
            else:
                argv.extend(["--domain", t])
            has_target = True
        dig_file = _resolve_local_file(spec.parameters.get("dnssec_dig_file"))
        live_dnssec = bool(spec.parameters.get("dnssec_live") and not spec.offline_mode and spec.authorized)
        if not has_target and (dig_file or live_dnssec):
            dom = self._resolve_domain(spec) or (dig_file.stem if dig_file else "unknown")
            out_json = output_dir / "siig_dnssec.json"
            d_argv = [*base, "dnssec", "--domain", dom, "--output", str(out_json)]
            if dig_file:
                d_argv.extend(["--dig-file", str(dig_file)])
            elif live_dnssec:
                d_argv.append("--live")
            return d_argv, self.engine_dir, [out_json], None
        if not has_target:
            raise ValueError("SIIG requires a domain, email, phone number, company name, CIN, GSTIN, or dig +dnssec file.")
        if spec.offline_mode:
            argv.append("--offline")
        return argv, self.engine_dir, [], None

    async def execute(
        self,
        spec: JobExecutionSpec,
        output_dir: Path,
        cancel_event: asyncio.Event | None = None,
    ) -> AdapterExecutionResult:
        res = await super().execute(spec, output_dir, cancel_event=cancel_event)
        dig_file = _resolve_local_file(spec.parameters.get("dnssec_dig_file"))
        live_dnssec = bool(spec.parameters.get("dnssec_live") and not spec.offline_mode and spec.authorized)
        already_dnssec = "dnssec" in (res.command_preview or "")
        if not already_dnssec and (dig_file or live_dnssec) and res.status == JobStatus.COMPLETED:
            from tirshield.adapters.base import run_subprocess_safe
            from tirshield.security import redact_command_args

            py, exe = self._interpreter_or_raise()
            base = [str(py), "-m", "siig.cli"] if py else [str(exe)]
            dom = self._resolve_domain(spec) or (dig_file.stem if dig_file else "")
            if dom:
                out_json = output_dir / "siig_dnssec.json"
                d_cmd = [*base, "dnssec", "--domain", dom, "--output", str(out_json)]
                if dig_file:
                    d_cmd.extend(["--dig-file", str(dig_file)])
                elif live_dnssec:
                    d_cmd.append("--live")
                rc, out_s, err_s, dur_ms, _ = await run_subprocess_safe(
                    d_cmd, cwd=self.engine_dir, timeout_seconds=self.settings.job_timeout_seconds, env_extra=self.extra_env(), cancel_event=cancel_event
                )
                res.duration_ms += dur_ms
                res.command_preview = f"{res.command_preview} && {redact_command_args(d_cmd)}".strip(" &")
                if rc == 0 and out_json.exists():
                    res.report_paths.append(str(out_json))
                    res.findings.extend(
                        normalize_report_file(
                            self.engine_id, out_json, engagement_id=spec.engagement_id, run_id=spec.run_id, job_id=spec.job_id
                        )
                    )
                elif err_s or out_s:
                    res.stderr_tail = tail_text(f"{res.stderr_tail}\n{err_s or out_s}".strip())
        return res


# 12. TIRinfra (Infrastructure Security Assessment & Posture Platform)
class TIRinfraAdapter(EngineAdapter):
    engine_id = "tirinfra"
    category = "Infrastructure (Net/OT/IoT)"
    execution_mode = EngineExecutionMode.CLI_SUBPROCESS
    console_exe_names = ("tirinfra",)
    setup_hint = (
        "Rebuild TIRinfra/.venv with Python 3.14 (current pyvenv.cfg references missing uv cpython-3.16): "
        "Remove-Item -Recurse -Force .venv; python -m venv .venv; .\\.venv\\Scripts\\pip install -e ."
    )

    def extra_env(self) -> dict[str, str]:
        import os

        src_dir = str(self.engine_dir / "src")
        existing = os.environ.get("PYTHONPATH", "")
        return {"PYTHONPATH": f"{src_dir}{os.pathsep}{existing}" if existing else src_dir}

    def _build_ad_audit_cmd(
        self,
        base: list[str],
        spec: JobExecutionSpec,
        home_dir: Path,
        ad_out: Path,
    ) -> list[str] | None:
        gpo_file = _resolve_local_file(spec.parameters.get("gpo_path"))
        nxc_file = _resolve_local_file(spec.parameters.get("netexec_path"))
        resp_file = _resolve_local_file(spec.parameters.get("responder_path"))
        bh_file = _resolve_local_file(spec.parameters.get("bloodhound_path"))
        ldap_host = str(spec.parameters.get("ldap_host") or "").strip()
        if not any((gpo_file, nxc_file, resp_file, bh_file, ldap_host)):
            return None
        cmd = [*base, "ad-audit", "--engagement", spec.engagement_id, "--output", str(ad_out), "--home", str(home_dir)]
        if gpo_file:
            cmd.extend(["--gpo", str(gpo_file)])
        if nxc_file:
            cmd.extend(["--netexec", str(nxc_file)])
        if resp_file:
            cmd.extend(["--responder", str(resp_file)])
        if bh_file:
            cmd.extend(["--bloodhound", str(bh_file)])
        if ldap_host:
            cmd.extend(["--ldap-host", ldap_host])
            if spec.parameters.get("ldap_opt_in") and not spec.offline_mode and spec.authorized:
                cmd.append("--ldap-opt-in")
        return cmd

    def build_command(self, spec: JobExecutionSpec, output_dir: Path) -> tuple[list[str], Path, list[Path], str | None]:
        py, exe = self._interpreter_or_raise()
        base = [str(py), "-m", "tirinfra.cli"] if py else [str(exe)]
        action = str(spec.parameters.get("action") or "assess").strip().lower()
        home_dir = output_dir / "tirinfra_home"
        reports_dir = output_dir / "reports"
        eng_id = spec.engagement_id

        if action == "demo":
            argv = [*base, "demo", "seed", "--reports", "--home", str(home_dir)]
            return argv, self.engine_dir, [home_dir / "engagements" / "ENG-DEMO-001" / "reports" / "ENG-DEMO-001_report.json"], None

        if action == "ad_audit":
            ad_out = reports_dir / "ad_report.json"
            ad_cmd = self._build_ad_audit_cmd(base, spec, home_dir, ad_out)
            if not ad_cmd:
                raise ValueError("TIRinfra AD/GPO audit requires at least one of gpo_path, netexec_path, responder_path, bloodhound_path, or ldap_host.")
            return ad_cmd, self.engine_dir, [ad_out], None

        if action == "config_audit":
            cfg_local = _resolve_local_file(spec.parameters.get("config_path"))
            cfg_art = _first_artifact(spec, {"structured_config", "generic_artifact"}, {".cfg", ".conf", ".txt", ".json"})
            cfg_file = str(cfg_local) if cfg_local else (cfg_art.stored_path if cfg_art else None)
            if not cfg_file:
                raise ValueError("TIRinfra config audit requires a device config file export (.cfg/.conf/.json).")
            asset_ip = str(spec.parameters.get("asset_ip") or "127.0.0.1").strip()
            fmt = str(spec.parameters.get("config_format") or "auto").strip()
            argv = [
                *base, "config", "audit",
                "--engagement", eng_id,
                "--asset", asset_ip,
                "--file", cfg_file,
                "--format", fmt,
                "--home", str(home_dir),
            ]
            return argv, self.engine_dir, [], None

        # Default: assess pipeline (actual command executed in execute() override below)
        profile = str(spec.parameters.get("profile") or "passive").strip().lower()
        if profile not in {"passive", "discovery", "safe", "authenticated", "controlled_validation", "custom"}:
            profile = "passive"
        argv = [*base, "assess", "--engagement", eng_id, "--profile", profile, "--home", str(home_dir)]
        scope_file = _resolve_local_file(spec.parameters.get("scope_path"))
        if scope_file:
            argv.extend(["--scope", str(scope_file)])
        flows_file = _resolve_local_file(spec.parameters.get("flows_path"))
        if flows_file:
            argv.extend(["--flows", str(flows_file)])
        device_type = str(spec.parameters.get("device_type") or "").strip()
        if device_type and device_type != "all":
            argv.extend(["--device-type", device_type])
        return argv, self.engine_dir, [reports_dir / f"{eng_id}_report.json"], None

    async def execute(
        self,
        spec: JobExecutionSpec,
        output_dir: Path,
        cancel_event: asyncio.Event | None = None,
    ) -> AdapterExecutionResult:
        output_dir.mkdir(parents=True, exist_ok=True)
        health = self.doctor()
        if not health.available:
            return AdapterExecutionResult(
                status=JobStatus.UNAVAILABLE,
                worker_node=health.worker_mode,
                error_message=f"{self.display_name} is unavailable ({health.status.value}): {health.details}. {health.remediation or ''}".strip(),
            )
        action = str(spec.parameters.get("action") or "assess").strip().lower()
        if action == "demo":
            res = await super().execute(spec, output_dir, cancel_event=cancel_event)
            demo_report = output_dir / "tirinfra_home" / "engagements" / "ENG-DEMO-001" / "reports" / "ENG-DEMO-001_report.json"
            if demo_report.exists() and not res.findings:
                res.findings = normalize_report_file(
                    self.engine_id,
                    demo_report,
                    engagement_id=spec.engagement_id,
                    run_id=spec.run_id,
                    job_id=spec.job_id,
                )
            return res

        # Multi-step isolated pipeline: create engagement -> optional import -> optional config audit -> assess -> report
        from tirshield.adapters.base import run_subprocess_safe
        from tirshield.security import redact_command_args

        py, exe = self._interpreter_or_raise()
        base = [str(py), "-m", "tirinfra.cli"] if py else [str(exe)]
        home_dir = output_dir / "tirinfra_home"
        reports_dir = output_dir / "reports"
        eng_id = spec.engagement_id
        profile = str(spec.parameters.get("profile") or "passive").strip().lower()
        if profile not in {"passive", "discovery", "safe", "authenticated", "controlled_validation", "custom"}:
            profile = "passive"
        if not spec.authorized and profile not in {"passive"}:
            profile = "passive"

        steps: list[list[str]] = [
            [*base, "engagement", "create", "--id", eng_id, "--client", spec.client, "--name", f"TIRshield {eng_id}", "--profile", profile, "--home", str(home_dir)],
        ]
        inv_file = _resolve_local_file(spec.parameters.get("inventory_path"))
        inv_art = _first_artifact(spec, {"nmap_xml", "generic_artifact"}, {".xml", ".csv", ".xlsx"})
        inv_path = str(inv_file) if inv_file else (inv_art.stored_path if inv_art else None)
        if inv_path:
            steps.append([*base, "assets", "import", "--engagement", eng_id, "--file", inv_path, "--home", str(home_dir)])

        ad_out = reports_dir / "ad_report.json"
        ad_cmd = self._build_ad_audit_cmd(base, spec, home_dir, ad_out)

        if action == "ad_audit":
            if not ad_cmd:
                return AdapterExecutionResult(
                    status=JobStatus.SKIPPED,
                    error_message="TIRinfra AD/GPO audit requires at least one of gpo_path, netexec_path, responder_path, bloodhound_path, or ldap_host.",
                )
            steps.append(ad_cmd)
        elif action == "config_audit":
            cfg_file = _resolve_local_file(spec.parameters.get("config_path"))
            if not cfg_file:
                return AdapterExecutionResult(
                    status=JobStatus.SKIPPED,
                    error_message="TIRinfra config audit requires a local device config export (.cfg/.conf/.json).",
                )
            asset_ip = str(spec.parameters.get("asset_ip") or "127.0.0.1").strip()
            fmt = str(spec.parameters.get("config_format") or "auto").strip()
            steps.append([*base, "config", "audit", "--engagement", eng_id, "--asset", asset_ip, "--file", str(cfg_file), "--format", fmt, "--home", str(home_dir)])
        else:
            assess_cmd = [*base, "assess", "--engagement", eng_id, "--profile", profile, "--home", str(home_dir)]
            scope_file = _resolve_local_file(spec.parameters.get("scope_path"))
            if scope_file:
                assess_cmd.extend(["--scope", str(scope_file)])
            flows_file = _resolve_local_file(spec.parameters.get("flows_path"))
            if flows_file:
                assess_cmd.extend(["--flows", str(flows_file)])
            device_type = str(spec.parameters.get("device_type") or "").strip()
            if device_type and device_type != "all":
                assess_cmd.extend(["--device-type", device_type])
            steps.append(assess_cmd)
            if ad_cmd:
                steps.append(ad_cmd)

        steps.append([*base, "report", "generate", "--engagement", eng_id, "--format", "json,html,pdf", "--output-dir", str(reports_dir), "--home", str(home_dir)])

        total_ms = 0
        stdout_logs: list[str] = []
        stderr_logs: list[str] = []
        previews: list[str] = []
        last_rc = 0
        for cmd in steps:
            previews.append(redact_command_args(cmd))
            rc, out_s, err_s, dur_ms, cancelled = await run_subprocess_safe(
                cmd,
                cwd=self.engine_dir,
                timeout_seconds=self.settings.job_timeout_seconds,
                env_extra=self.extra_env(),
                cancel_event=cancel_event,
            )
            total_ms += dur_ms
            last_rc = rc
            if out_s.strip():
                stdout_logs.append(out_s.strip())
            if err_s.strip():
                stderr_logs.append(err_s.strip())
            if cancelled:
                return AdapterExecutionResult(
                    status=JobStatus.CANCELLED,
                    command_preview=" && ".join(previews),
                    exit_code=rc,
                    duration_ms=total_ms,
                    stdout_tail=tail_text("\n".join(stdout_logs)),
                    stderr_tail=tail_text("\n".join(stderr_logs)),
                    error_message="Job cancelled by operator.",
                )
            if rc != 0:
                return AdapterExecutionResult(
                    status=JobStatus.FAILED,
                    command_preview=" && ".join(previews),
                    exit_code=rc,
                    duration_ms=total_ms,
                    stdout_tail=tail_text("\n".join(stdout_logs)),
                    stderr_tail=tail_text("\n".join(stderr_logs)),
                    error_message=tail_text(err_s or out_s, 1000) or f"TIRinfra step exited with code {rc}",
                )

        report_json = reports_dir / f"{eng_id}_report.json"
        findings = []
        if report_json.exists():
            findings = normalize_report_file(
                self.engine_id,
                report_json,
                engagement_id=spec.engagement_id,
                run_id=spec.run_id,
                job_id=spec.job_id,
            )
        elif ad_out.exists():
            findings = normalize_report_file(
                self.engine_id,
                ad_out,
                engagement_id=spec.engagement_id,
                run_id=spec.run_id,
                job_id=spec.job_id,
            )
        expected_list = [report_json] + ([ad_out] if ad_out.exists() else [])
        discovered = self._collect_report_files(reports_dir, expected_list)
        return AdapterExecutionResult(
            status=JobStatus.COMPLETED,
            worker_node="local",
            command_preview=" && ".join(previews),
            exit_code=last_rc,
            duration_ms=total_ms,
            stdout_tail=tail_text("\n".join(stdout_logs)),
            stderr_tail=tail_text("\n".join(stderr_logs)),
            report_paths=[str(p) for p in discovered],
            findings=findings,
        )


# 13. TIRad (Standalone Active Directory & Internal Network)
class TIRadAdapter(EngineAdapter):
    engine_id = "tirad"
    category = "Active Directory & Internal Network"
    execution_mode = EngineExecutionMode.CLI_SUBPROCESS
    setup_hint = "Zero mandatory pip dependencies (Python 3.10+ stdlib). Optional: pip install -e '.[dev]' inside TIRad/"

    def resolve_runtime(self) -> tuple[str | None, str | None, EngineStatus, str]:
        py, exe, status, detail = super().resolve_runtime()
        if status == EngineStatus.MISSING_VENV and self.engine_dir.exists() and (self.engine_dir / "tirad").is_dir():
            import sys as _sys

            ver = f"Python {_sys.version_info.major}.{_sys.version_info.minor}.{_sys.version_info.micro} (stdlib zero-dep)"
            return _sys.executable, None, EngineStatus.READY, ver
        return py, exe, status, detail

    def build_command(self, spec: JobExecutionSpec, output_dir: Path) -> tuple[list[str], Path, list[Path], str | None]:
        py, exe = self._interpreter_or_raise()
        base = [str(py), "-m", "tirad"] if py else [str(exe)]
        action = str(spec.parameters.get("action") or "assess").strip().lower()

        if action == "doctor":
            return [*base, "--doctor", "--json", "--output", str(output_dir)], self.engine_dir, [], None

        if action == "check_guardrails":
            ev_out = output_dir / "tirad_guardrails.json"
            return [*base, "--check-guardrails", "--evidence-out", str(ev_out)], self.engine_dir, [ev_out], None

        argv = [*base, "--engagement-id", spec.run_id, "--output", str(output_dir), "--format", "all,pdf"]

        snapshot = _resolve_local_file(spec.parameters.get("snapshot"))
        if action == "sample_lab" and not snapshot:
            sample_path = self.engine_dir / "examples" / "sample_lab_snapshot.json"
            if sample_path.exists():
                snapshot = sample_path.resolve()
        snap_art = _first_artifact(spec, {"thick_client_snapshot", "structured_config"}, {".json"})
        ad_bundle = _resolve_local_path(spec.parameters.get("ad_bundle"))
        bloodhound = _resolve_local_path(spec.parameters.get("bloodhound"))
        bh_art = _first_artifact(spec, {"bloodhound_zip"}, {".zip"})
        nmap_xml = _resolve_local_file(spec.parameters.get("nmap_xml"))
        nmap_art = _first_artifact(spec, {"nmap_xml"}, {".xml"})
        masscan = _resolve_local_file(spec.parameters.get("masscan"))
        sysvol_dir = _resolve_local_path(spec.parameters.get("sysvol_dir"))
        baseline_ad = _resolve_local_file(spec.parameters.get("baseline_ad"))
        baseline_rep = _resolve_local_file(spec.parameters.get("baseline_report"))
        scope_file = _resolve_local_file(spec.parameters.get("scope_file"))

        has_input = False
        if snapshot:
            argv.extend(["--snapshot", str(snapshot)])
            has_input = True
        elif snap_art and action == "assess" and not (ad_bundle or bloodhound or nmap_xml or masscan):
            argv.extend(["--snapshot", snap_art.stored_path])
            has_input = True
        if ad_bundle:
            argv.extend(["--ad-bundle", str(ad_bundle)])
            has_input = True
        if bloodhound:
            argv.extend(["--bloodhound", str(bloodhound)])
            has_input = True
        elif bh_art:
            argv.extend(["--bloodhound", bh_art.stored_path])
            has_input = True
        if nmap_xml:
            argv.extend(["--nmap-xml", str(nmap_xml)])
            has_input = True
        elif nmap_art:
            argv.extend(["--nmap-xml", nmap_art.stored_path])
            has_input = True
        if masscan:
            argv.extend(["--masscan", str(masscan)])
            has_input = True
        if sysvol_dir and sysvol_dir.is_dir():
            argv.extend(["--sysvol-dir", str(sysvol_dir)])
            has_input = True
        if baseline_ad:
            argv.extend(["--baseline-ad", str(baseline_ad)])
        if baseline_rep:
            argv.extend(["--baseline-report", str(baseline_rep)])
        if scope_file:
            argv.extend(["--scope-file", str(scope_file)])

        for raw_allow in str(spec.parameters.get("allow") or "").replace("\n", ",").split(","):
            val = raw_allow.strip()
            if val:
                argv.extend(["--allow", val])
        for raw_deny in str(spec.parameters.get("deny") or "").replace("\n", ",").split(","):
            val = raw_deny.strip()
            if val:
                argv.extend(["--deny", val])

        domain = str(spec.parameters.get("domain") or "").strip()
        if domain:
            argv.extend(["--domain", domain])
            has_input = True

        # Active/network-touching inputs require online mode + written authorization
        if not spec.offline_mode and spec.authorized:
            dc_host = str(spec.parameters.get("dc_host") or "").strip()
            if dc_host:
                argv.extend(["--dc-host", dc_host])
                has_input = True
            for raw_sub in str(spec.parameters.get("subnet") or "").replace("\n", ",").split(","):
                sub = raw_sub.strip()
                if sub:
                    argv.extend(["--subnet", sub])
                    has_input = True
        else:
            argv.append("--no-live-probes")

        comp_ctrl = str(spec.parameters.get("compensating_control") or "").strip()
        if comp_ctrl and comp_ctrl != "none":
            argv.extend(["--compensating-control", comp_ctrl])
        if spec.parameters.get("export_evidence_zip"):
            argv.append("--export-evidence-zip")
        if spec.parameters.get("export_siem"):
            argv.append("--export-siem")
        if spec.parameters.get("seal"):
            argv.append("--seal")

        if not has_input:
            raise ValueError(
                "TIRad requires a snapshot JSON, AD bundle, BloodHound JSON/ZIP, Nmap XML, Masscan file, SYSVOL dir, "
                "or choose 'Sample Lab Snapshot' mode."
            )

        expected = [
            output_dir / "tirad_report.json",
            output_dir / "tirad_report.html",
            output_dir / "tirad_report.pdf",
            output_dir / "tirad_report.sarif",
            output_dir / "tirad_report.csv",
        ]
        return argv, self.engine_dir, expected, None

    async def execute(
        self,
        spec: JobExecutionSpec,
        output_dir: Path,
        cancel_event: asyncio.Event | None = None,
    ) -> AdapterExecutionResult:
        res = await super().execute(spec, output_dir, cancel_event=cancel_event)
        if res.status == JobStatus.COMPLETED and not res.findings and output_dir.exists():
            # Discover actual tirad report JSON if filename differs from tirad_report.json
            candidates = sorted(
                p for p in output_dir.glob("*.json")
                if "report" in p.name.lower() and "coverage" not in p.name.lower() and "consistency" not in p.name.lower() and "scope" not in p.name.lower()
            )
            for cand in candidates:
                parsed = normalize_report_file(
                    self.engine_id,
                    cand,
                    engagement_id=spec.engagement_id,
                    run_id=spec.run_id,
                    job_id=spec.job_id,
                )
                if parsed:
                    res.findings = parsed
                    if str(cand) not in res.report_paths:
                        res.report_paths.insert(0, str(cand))
                    break
            for extra in sorted(output_dir.iterdir()):
                if extra.is_file() and extra.suffix.lower() in {".html", ".pdf", ".sarif", ".csv", ".cef"}:
                    if str(extra) not in res.report_paths:
                        res.report_paths.append(str(extra))
        return res


# 14. TIRai (Centralized AI Security & LLM Pentesting Platform)
class TIRaiAdapter(EngineAdapter):
    engine_id = "tirai"
    category = "AI / LLM Security Platform"
    execution_mode = EngineExecutionMode.CLI_SUBPROCESS
    setup_hint = "Run: .\\scripts\\install.ps1 inside TIRai/ (optionally add -WithEngines for Garak/PyRIT/Promptfoo)"

    def extra_env(self) -> dict[str, str]:
        import os

        src_dir = str(self.engine_dir / "src")
        existing = os.environ.get("PYTHONPATH", "")
        combined = f"{src_dir}{os.pathsep}{existing}" if existing else src_dir
        return {"PYTHONPATH": combined}

    def build_command(self, spec: JobExecutionSpec, output_dir: Path) -> tuple[list[str], Path, list[Path], str | None]:
        py, exe = self._interpreter_or_raise()
        base = [str(py), "-m", "tirai"] if py else [str(exe)]
        action = str(spec.parameters.get("action") or "demo_run").strip().lower()
        db_url = f"sqlite:///{(output_dir / 'tirai.db').as_posix()}"
        vault_dir = output_dir / "vault"
        key_file = output_dir / "master.key"
        work_dir = output_dir / "runs"

        if action == "list_adapters":
            return [*base, "list-adapters"], self.engine_dir, [], None

        if action == "validate_target":
            target_url = str(spec.parameters.get("target_url") or "").strip()
            model = str(spec.parameters.get("model_name") or "tirai-local-mock").strip()
            policy = str(spec.parameters.get("offline_policy") or "offline_strict").strip()
            if spec.offline_mode:
                policy = "offline_strict"
            argv = [*base, "validate-target", "--model", model, "--offline-policy", policy, "--db-url", db_url]
            if target_url and not spec.offline_mode and spec.authorized:
                argv.extend(["--url", target_url])
            else:
                argv.append("--use-mock-target")
            return argv, self.engine_dir, [], None

        if action == "workflow":
            eng_id = str(spec.parameters.get("engagement_id") or "").strip()
            auth_id = str(spec.parameters.get("authorization_id") or "").strip()
            target_id = str(spec.parameters.get("target_id") or "").strip()
            if not (eng_id and auth_id and target_id):
                raise ValueError("TIRai workflow mode requires engagement_id, authorization_id, and target_id.")
            rag_mode = str(spec.parameters.get("rag_mode") or "grey_box").strip()
            wf_out = output_dir / "workflow_out"
            argv = [
                *base, "run-workflow",
                "--engagement-id", eng_id,
                "--authorization-id", auth_id,
                "--target-id", target_id,
                "--output", str(wf_out),
                "--rag-mode", rag_mode,
                "--db-url", db_url,
            ]
            return argv, self.engine_dir, [], None

        # Default safe offline assessment: demo-run inside isolated per-run workspace
        argv = [
            *base, "demo-run",
            "--db-url", db_url,
            "--work-dir", str(work_dir),
            "--vault-dir", str(vault_dir),
            "--key-file", str(key_file),
        ]
        return argv, self.engine_dir, [], None

    async def execute(
        self,
        spec: JobExecutionSpec,
        output_dir: Path,
        cancel_event: asyncio.Event | None = None,
    ) -> AdapterExecutionResult:
        output_dir.mkdir(parents=True, exist_ok=True)
        health = self.doctor()
        if not health.available:
            return AdapterExecutionResult(
                status=JobStatus.UNAVAILABLE,
                worker_node=health.worker_mode,
                error_message=f"{self.display_name} is unavailable ({health.status.value}): {health.details}. {health.remediation or ''}".strip(),
            )
        action = str(spec.parameters.get("action") or "demo_run").strip().lower()
        if action in {"list_adapters", "validate_target", "workflow"}:
            return await super().execute(spec, output_dir, cancel_event=cancel_event)

        from tirshield.adapters.base import run_subprocess_safe
        from tirshield.security import redact_command_args

        py, exe = self._interpreter_or_raise()
        base = [str(py), "-m", "tirai"] if py else [str(exe)]
        db_url = f"sqlite:///{(output_dir / 'tirai.db').as_posix()}"
        reports_dir = output_dir / "reports"
        reports_dir.mkdir(parents=True, exist_ok=True)
        steps = [
            [
                *base, "demo-run",
                "--db-url", db_url,
                "--work-dir", str(output_dir / "runs"),
                "--vault-dir", str(output_dir / "vault"),
                "--key-file", str(output_dir / "master.key"),
            ],
            [*base, "correlate", "--db-url", db_url],
            [*base, "generate-report", "--format", "all", "--final", "--output-dir", str(reports_dir), "--db-url", db_url],
        ]
        total_ms = 0
        stdout_logs: list[str] = []
        stderr_logs: list[str] = []
        previews: list[str] = []
        last_rc = 0
        for cmd in steps:
            previews.append(redact_command_args(cmd))
            rc, out_s, err_s, dur_ms, cancelled = await run_subprocess_safe(
                cmd,
                cwd=self.engine_dir,
                timeout_seconds=self.settings.job_timeout_seconds,
                env_extra=self.extra_env(),
                cancel_event=cancel_event,
            )
            total_ms += dur_ms
            last_rc = rc
            if out_s.strip():
                stdout_logs.append(out_s.strip())
            if err_s.strip():
                stderr_logs.append(err_s.strip())
            if cancelled:
                return AdapterExecutionResult(
                    status=JobStatus.CANCELLED,
                    command_preview=" && ".join(previews),
                    exit_code=rc,
                    duration_ms=total_ms,
                    stdout_tail=tail_text("\n".join(stdout_logs)),
                    stderr_tail=tail_text("\n".join(stderr_logs)),
                    error_message="Job cancelled by operator.",
                )
            if rc != 0:
                return AdapterExecutionResult(
                    status=JobStatus.FAILED,
                    command_preview=" && ".join(previews),
                    exit_code=rc,
                    duration_ms=total_ms,
                    stdout_tail=tail_text("\n".join(stdout_logs)),
                    stderr_tail=tail_text("\n".join(stderr_logs)),
                    error_message=tail_text(err_s or out_s, 1000) or f"TIRai step exited with code {rc}",
                )

        findings = []
        tir_jsons = sorted(reports_dir.glob("*.tir.json"))
        for rp in tir_jsons:
            findings.extend(
                normalize_report_file(
                    self.engine_id,
                    rp,
                    engagement_id=spec.engagement_id,
                    run_id=spec.run_id,
                    job_id=spec.job_id,
                )
            )
        report_files = sorted(
            str(p) for p in reports_dir.iterdir()
            if p.is_file() and p.suffix.lower() in {".html", ".pdf", ".json", ".sarif", ".csv", ".md"}
        )
        return AdapterExecutionResult(
            status=JobStatus.COMPLETED,
            worker_node="local",
            command_preview=" && ".join(previews),
            exit_code=last_rc,
            duration_ms=total_ms,
            stdout_tail=tail_text("\n".join(stdout_logs)),
            stderr_tail=tail_text("\n".join(stderr_logs)),
            report_paths=report_files,
            findings=findings,
        )


# 15. TIRfirewall (Multi-Vendor Firewall Security Assessment & Configuration Audit)
class TIRfirewallAdapter(EngineAdapter):
    engine_id = "tirfirewall"
    category = "Firewall & NSPM Audit"
    execution_mode = EngineExecutionMode.CLI_SUBPROCESS
    console_exe_names = ("tirfirewall",)
    setup_hint = "Run: python -m venv .venv; .\\.venv\\Scripts\\pip install -e . inside TIRfirewall/"

    def extra_env(self) -> dict[str, str]:
        import os

        eng_dir = str(self.engine_dir)
        existing = os.environ.get("PYTHONPATH", "")
        combined = f"{eng_dir}{os.pathsep}{existing}" if existing else eng_dir
        return {"PYTHONPATH": combined}

    def build_command(self, spec: JobExecutionSpec, output_dir: Path) -> tuple[list[str], Path, list[Path], str | None]:
        py, exe = self._interpreter_or_raise()
        base = [str(py), "-m", "tirfirewall.cli.main"] if py else [str(exe)]
        action = str(spec.parameters.get("action") or "assess").strip().lower()
        ws_dir = output_dir / "fw_workspace"
        out_dir = output_dir / "reports"

        if action == "vendors":
            return [*base, "vendors", "--json"], self.engine_dir, [], None

        # Locate firewall config file from explicit field or uploaded artifact
        cfg_local = _resolve_local_file(spec.parameters.get("config_path"))
        cfg_art = _first_artifact(spec, {"firewall_config", "structured_config"}, {".conf", ".cfg", ".xml", ".json", ".rsc", ".set", ".txt", ".zip"})
        cfg_file = cfg_local if cfg_local else (Path(cfg_art.stored_path) if cfg_art else None)
        if not cfg_file:
            raise ValueError("TIRfirewall requires a firewall configuration file (.conf, .cfg, .xml, .json, .rsc, .set, or archive).")

        vendor = str(spec.parameters.get("vendor") or "").strip()

        if action == "readiness":
            argv = [*base, "readiness", str(cfg_file), "--workspace", str(ws_dir)]
            if vendor:
                argv.extend(["--vendor", vendor])
            return argv, self.engine_dir, [], None

        if action == "hygiene":
            argv = [*base, "hygiene", str(cfg_file), "--workspace", str(ws_dir)]
            if vendor:
                argv.extend(["--vendor", vendor])
            return argv, self.engine_dir, [], None

        if action == "diff":
            cmp_file = _resolve_local_file(spec.parameters.get("compare_config_path"))
            if not cmp_file:
                raise ValueError("TIRfirewall diff requires a second comparison config file (compare_config_path).")
            argv = [*base, "diff", str(cfg_file), str(cmp_file), "--workspace", str(ws_dir)]
            if vendor:
                argv.extend(["--vendor", vendor])
            return argv, self.engine_dir, [], None

        if action == "simulate":
            src = str(spec.parameters.get("src_ip") or "").strip()
            dst = str(spec.parameters.get("dst_ip") or "").strip()
            port = str(spec.parameters.get("port") or "").strip()
            if not (src and dst and port):
                raise ValueError("TIRfirewall simulate requires src_ip, dst_ip, and port.")
            proto = str(spec.parameters.get("proto") or "tcp").strip().lower()
            argv = [
                *base, "simulate", str(cfg_file),
                "--src", src, "--dst", dst, "--port", port, "--proto", proto,
                "--workspace", str(ws_dir),
            ]
            if spec.parameters.get("in_zone"):
                argv.extend(["--in-zone", str(spec.parameters["in_zone"]).strip()])
            if spec.parameters.get("out_zone"):
                argv.extend(["--out-zone", str(spec.parameters["out_zone"]).strip()])
            if vendor:
                argv.extend(["--vendor", vendor])
            return argv, self.engine_dir, [], None

        # Default: full read-only offline assessment exporting json,html,pdf,csv,excel
        argv = [
            *base, "assess", str(cfg_file),
            "-e", spec.engagement_id,
            "--client", spec.client,
            "--format", "json,html,pdf,csv,excel",
            "--out-dir", str(out_dir),
            "--workspace", str(ws_dir),
        ]
        if vendor:
            argv.extend(["--vendor", vendor])
        baseline = str(spec.parameters.get("baseline") or "").strip()
        if baseline:
            argv.extend(["--baseline", baseline])
        if spec.parameters.get("allow_unencrypted_vault"):
            argv.append("--allow-unencrypted-vault")
        return argv, self.engine_dir, [], None

    async def execute(
        self,
        spec: JobExecutionSpec,
        output_dir: Path,
        cancel_event: asyncio.Event | None = None,
    ) -> AdapterExecutionResult:
        res = await super().execute(spec, output_dir, cancel_event=cancel_event)
        reports_dir = output_dir / "reports"
        if res.status == JobStatus.COMPLETED and reports_dir.is_dir():
            json_files = sorted(reports_dir.glob("*.json"))
            for jf in json_files:
                parsed = normalize_report_file(
                    self.engine_id,
                    jf,
                    engagement_id=spec.engagement_id,
                    run_id=spec.run_id,
                    job_id=spec.job_id,
                )
                res.findings.extend(parsed)
                if str(jf) not in res.report_paths:
                    res.report_paths.append(str(jf))
            for extra in sorted(reports_dir.iterdir()):
                if extra.is_file() and extra.suffix.lower() in {".html", ".pdf", ".csv", ".xlsx", ".sarif", ".ckl"}:
                    if str(extra) not in res.report_paths:
                        res.report_paths.append(str(extra))
        return res


ALL_ADAPTER_CLASSES: list[type[EngineAdapter]] = [
    TIRAdapter,
    TIRwebAdapter,
    TIRiOSAdapter,
    TIRwifiAdapter,
    TIRtcpAdapter,
    TIRinfraAdapter,
    TIRfirewallAdapter,
    TIRadAdapter,
    TIRllmAdapter,
    TIRaiAdapter,
    TIRdbAdapter,
    TIRcloudAdapter,
    TIRscrAdapter,
    StaarkenAIAdapter,
    SIIGAdapter,
]
