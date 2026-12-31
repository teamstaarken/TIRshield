"""Base adapter contract, cross-platform venv/health checks, and safe subprocess runner."""

from __future__ import annotations

import asyncio
import os
import shutil
import subprocess
import sys
import time
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

from tirshield.config import EnginePathConfig, Settings
from tirshield.models import (
    AdapterExecutionResult,
    EngineExecutionMode,
    EngineHealth,
    EngineStatus,
    JobExecutionSpec,
    JobStatus,
)
from tirshield.normalizer import normalize_report_file
from tirshield.security import redact_command_args, redact_secrets, tail_text


def _find_venv_python(engine_dir: Path) -> Path | None:
    """Locate an isolated virtual environment Python inside an engine directory."""
    candidates = [
        engine_dir / ".venv" / "Scripts" / "python.exe",
        engine_dir / "venv" / "Scripts" / "python.exe",
        engine_dir / ".venv" / "bin" / "python",
        engine_dir / "venv" / "bin" / "python",
    ]
    for cand in candidates:
        if cand.exists():
            return cand
    return None


def _find_venv_exe(engine_dir: Path, exe_names: tuple[str, ...]) -> Path | None:
    for venv_name in (".venv", "venv"):
        for bin_dir in ("Scripts", "bin"):
            folder = engine_dir / venv_name / bin_dir
            if not folder.exists():
                continue
            for name in exe_names:
                for suffix in ("", ".exe"):
                    cand = folder / f"{name}{suffix}"
                    if cand.exists():
                        return cand
    return None


def _check_pyvenv_health(python_path: Path) -> tuple[bool, str]:
    """Quickly verify a venv Python interpreter isn't pointing to a missing base Python."""
    venv_root = python_path.parent.parent
    cfg = venv_root / "pyvenv.cfg"
    if cfg.exists():
        try:
            text = cfg.read_text(encoding="utf-8", errors="ignore")
            for line in text.splitlines():
                if "=" not in line:
                    continue
                k, v = line.split("=", 1)
                if k.strip().lower() == "home":
                    home_path = Path(v.strip())
                    if not home_path.exists():
                        return False, f"venv base Python missing at '{home_path}'"
        except OSError:
            pass
    try:
        proc = subprocess.run(
            [str(python_path), "--version"],
            capture_output=True,
            text=True,
            timeout=5,
            shell=False,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).strip()
            return False, err or f"exit code {proc.returncode}"
        ver = (proc.stdout or proc.stderr).strip()
        return True, ver
    except Exception as exc:  # pragma: no cover - defensive
        return False, str(exc)


async def run_subprocess_safe(
    args: list[str],
    *,
    cwd: Path,
    timeout_seconds: int = 600,
    env_extra: dict[str, str] | None = None,
    stdin_text: str | None = None,
    cancel_event: asyncio.Event | None = None,
) -> tuple[int, str, str, int, bool]:
    """Execute a subprocess safely without shell=True, supporting timeout and cancel."""
    start = time.monotonic()
    env = os.environ.copy()
    env.setdefault("PYTHONUTF8", "1")
    env.setdefault("PYTHONIOENCODING", "utf-8")
    if env_extra:
        env.update(env_extra)

    proc = await asyncio.create_subprocess_exec(
        *args,
        cwd=str(cwd),
        env=env,
        stdin=asyncio.subprocess.PIPE if stdin_text is not None else None,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )

    comm_task = asyncio.create_task(
        proc.communicate(input=stdin_text.encode("utf-8") if stdin_text is not None else None)
    )
    cancelled = False
    deadline = start + timeout_seconds

    try:
        while not comm_task.done():
            if cancel_event and cancel_event.is_set():
                cancelled = True
                proc.terminate()
                try:
                    await asyncio.wait_for(proc.wait(), timeout=3)
                except asyncio.TimeoutError:
                    proc.kill()
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                proc.terminate()
                try:
                    await asyncio.wait_for(proc.wait(), timeout=3)
                except asyncio.TimeoutError:
                    proc.kill()
                duration_ms = int((time.monotonic() - start) * 1000)
                return -9, "", f"Process timed out after {timeout_seconds}s", duration_ms, False
            await asyncio.sleep(min(0.25, remaining))

        stdout_b, stderr_b = await comm_task
    except Exception:
        if not comm_task.done():
            comm_task.cancel()
        raise

    duration_ms = int((time.monotonic() - start) * 1000)
    stdout_s = stdout_b.decode("utf-8", errors="replace") if stdout_b else ""
    stderr_s = stderr_b.decode("utf-8", errors="replace") if stderr_b else ""
    rc = proc.returncode if proc.returncode is not None else -1
    return rc, stdout_s, stderr_s, duration_ms, cancelled


class EngineAdapter(ABC):
    """Standardized adapter interface implemented by each of the 11 TIR engines."""

    engine_id: str = ""
    category: str = ""
    execution_mode: EngineExecutionMode = EngineExecutionMode.CLI_SUBPROCESS
    console_exe_names: tuple[str, ...] = ()
    supports_offline: bool = True
    supports_remote_worker: bool = False
    setup_hint: str = ""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    @property
    def cfg(self) -> EnginePathConfig:
        return self.settings.engine_config(self.engine_id)

    @property
    def engine_dir(self) -> Path:
        return self.cfg.engine_dir(self.settings.workspace_root)

    @property
    def display_name(self) -> str:
        return self.cfg.display_name

    def resolve_runtime(self) -> tuple[str | None, str | None, EngineStatus, str]:
        """Return (python_path, exe_path, status, detail) without modifying engine folders."""
        eng_dir = self.engine_dir
        if not eng_dir.exists():
            return None, None, EngineStatus.MISSING_DIR, f"Engine directory not found: {eng_dir}"

        # 1. Explicit env overrides take priority
        if self.cfg.exe_override and Path(self.cfg.exe_override).exists():
            return None, self.cfg.exe_override, EngineStatus.READY, "Configured via executable override"
        if self.cfg.python_override:
            ov = Path(self.cfg.python_override)
            if ov.exists():
                ok, info = _check_pyvenv_health(ov)
                if ok:
                    return str(ov), None, EngineStatus.READY, f"Override Python ({info})"
                return str(ov), None, EngineStatus.BROKEN_VENV, f"Override Python broken: {info}"

        # 2. Isolated engine virtual environment
        venv_py = _find_venv_python(eng_dir)
        venv_exe = _find_venv_exe(eng_dir, self.console_exe_names) if self.console_exe_names else None
        if venv_py:
            ok, info = _check_pyvenv_health(venv_py)
            if ok:
                return str(venv_py), str(venv_exe) if venv_exe else None, EngineStatus.READY, info
            return (
                str(venv_py),
                str(venv_exe) if venv_exe else None,
                EngineStatus.BROKEN_VENV,
                f"Isolated venv cannot start: {info}",
            )

        # 3. Check globally installed CLI on PATH
        for name in self.console_exe_names:
            found = shutil.which(name)
            if found:
                return None, found, EngineStatus.DEGRADED, f"Found on PATH ({found}); no isolated .venv inside engine directory"

        return None, None, EngineStatus.MISSING_VENV, "No isolated .venv found inside engine directory"

    def doctor(self) -> EngineHealth:
        eng_dir = self.engine_dir
        py, exe, status, detail = self.resolve_runtime()
        available = status in {EngineStatus.READY, EngineStatus.DEGRADED, EngineStatus.REMOTE_READY}
        remediation = None
        if status == EngineStatus.BROKEN_VENV:
            remediation = (
                f"Rebuild the venv in {eng_dir} (current pyvenv.cfg references a missing Python binary), "
                f"or set TIRSHIELD_{self.engine_id.upper()}_PYTHON to a working interpreter."
            )
        elif status == EngineStatus.MISSING_VENV:
            remediation = self.setup_hint or f"Create an isolated .venv inside {eng_dir} and install its requirements."
        elif status == EngineStatus.MISSING_DIR:
            remediation = f"Clone/place {self.cfg.folder_name} at {eng_dir} or set TIRSHIELD_{self.engine_id.upper()}_DIR."
        return EngineHealth(
            engine_id=self.engine_id,
            display_name=self.display_name,
            category=self.category,
            execution_mode=self.execution_mode,
            status=status,
            available=available,
            directory_exists=eng_dir.exists(),
            directory_path=str(eng_dir),
            interpreter_path=py,
            executable_path=exe,
            service_url=self.cfg.service_url,
            version=detail if status == EngineStatus.READY and detail.startswith("Python") else None,
            worker_mode="local",
            supports_offline=self.supports_offline,
            supports_remote_worker=self.supports_remote_worker,
            details=detail,
            remediation=remediation,
        )

    def extra_env(self) -> dict[str, str]:
        """Prepend engine directory to PYTHONPATH so moved editable venvs resolve cleanly."""
        eng_dir = str(self.engine_dir)
        existing = os.environ.get("PYTHONPATH", "")
        combined = f"{eng_dir}{os.pathsep}{existing}" if existing else eng_dir
        return {"PYTHONPATH": combined}

    @abstractmethod
    def build_command(self, spec: JobExecutionSpec, output_dir: Path) -> tuple[list[str], Path, list[Path], str | None]:
        """Return (argv, cwd, expected_json_reports, optional_stdin_text)."""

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
        try:
            argv, cwd, expected_reports, stdin_text = self.build_command(spec, output_dir)
        except ValueError as exc:
            return AdapterExecutionResult(
                status=JobStatus.SKIPPED,
                error_message=str(exc),
            )

        preview = redact_command_args(argv)
        rc, stdout_s, stderr_s, duration_ms, cancelled = await run_subprocess_safe(
            argv,
            cwd=cwd,
            timeout_seconds=self.settings.job_timeout_seconds,
            env_extra=self.extra_env(),
            stdin_text=stdin_text,
            cancel_event=cancel_event,
        )

        if cancelled:
            return AdapterExecutionResult(
                status=JobStatus.CANCELLED,
                command_preview=preview,
                exit_code=rc,
                duration_ms=duration_ms,
                stdout_tail=tail_text(stdout_s),
                stderr_tail=tail_text(stderr_s),
                error_message="Job cancelled by operator.",
            )

        discovered = self._collect_report_files(output_dir, expected_reports)
        # Ensure every engine that emits HTML also yields a companion PDF deliverable
        html_files = [p for p in discovered if p.suffix.lower() == ".html"]
        pdf_stems = {p.stem.lower() for p in discovered if p.suffix.lower() == ".pdf"}
        if html_files:
            from tirshield.reporting import write_pdf_report

            for hf in html_files:
                if hf.stem.lower() not in pdf_stems:
                    cand_pdf = hf.with_suffix(".pdf")
                    try:
                        write_pdf_report(hf.read_text(encoding="utf-8", errors="ignore"), cand_pdf)
                        if cand_pdf.exists():
                            discovered.append(cand_pdf.resolve())
                            pdf_stems.add(cand_pdf.stem.lower())
                    except Exception:
                        pass
        _NON_FINDING_JSON_NAMES = {
            "dynamic_targets.json",
            "discovered_openapi.json",
            "draft_api_test_config.json",
            "attack_surface.json",
            "compliance_summary.json",
            "sbom.cdx.json",
            "sbom.spdx.json",
            "vex.cdx.json",
            "coverage_report.json",
            "consistency_report.json",
            "scope_assurance_report.json",
            "remediation_simulation.json",
            "attack_paths.json",
            "tirad_guardrails.json",
            "seal_manifest.json",
        }
        findings = []
        json_reports = [
            rp for rp in discovered
            if rp.suffix.lower() == ".json" and rp.name.lower() not in _NON_FINDING_JSON_NAMES
        ]
        for rp in json_reports:
            findings.extend(
                normalize_report_file(
                    self.engine_id,
                    rp,
                    engagement_id=spec.engagement_id,
                    run_id=spec.run_id,
                    job_id=spec.job_id,
                )
            )
        # Only fall back to SARIF when no primary JSON report produced findings (avoids duplicate lossy SARIF cards)
        if not findings:
            for rp in discovered:
                if rp.suffix.lower() == ".sarif":
                    findings.extend(
                        normalize_report_file(
                            self.engine_id,
                            rp,
                            engagement_id=spec.engagement_id,
                            run_id=spec.run_id,
                            job_id=spec.job_id,
                        )
                    )

        # Some CLIs exit with code 2 to signal CI severity gates even though reports succeeded
        ok_status = rc == 0 or (discovered and rc == 2)
        if not ok_status and rc == -9:
            status = JobStatus.FAILED
            err = f"Timed out after {self.settings.job_timeout_seconds}s"
        elif ok_status:
            status = JobStatus.COMPLETED
            err = ""
        else:
            status = JobStatus.FAILED
            err = tail_text(stderr_s or stdout_s, 1000) or f"Engine exited with code {rc}"

        return AdapterExecutionResult(
            status=status,
            worker_node="local",
            command_preview=preview,
            exit_code=rc,
            duration_ms=duration_ms,
            stdout_tail=tail_text(stdout_s),
            stderr_tail=tail_text(stderr_s),
            report_paths=[str(p) for p in discovered],
            findings=findings,
            error_message=redact_secrets(err),
        )

    def _collect_report_files(self, output_dir: Path, expected: list[Path]) -> list[Path]:
        found: list[Path] = []
        seen: set[Path] = set()
        for p in expected:
            if p.exists() and p.is_file() and p.resolve() not in seen:
                seen.add(p.resolve())
                found.append(p.resolve())
        for ext in ("*.json", "*.sarif", "*.html", "*.pdf", "*.csv"):
            for p in sorted(output_dir.glob(ext)):
                if p.is_file() and p.resolve() not in seen:
                    seen.add(p.resolve())
                    found.append(p.resolve())
        return found

    def _interpreter_or_raise(self) -> tuple[str | None, str | None]:
        py, exe, status, detail = self.resolve_runtime()
        if status not in {EngineStatus.READY, EngineStatus.DEGRADED}:
            raise ValueError(f"{self.display_name} runtime not ready: {detail}")
        return py, exe

    def _python_cmd(self, module_or_script: list[str]) -> list[str]:
        py, exe = self._interpreter_or_raise()
        if py:
            return [py, *module_or_script]
        if exe:
            return [exe]
        return [sys.executable, *module_or_script]
