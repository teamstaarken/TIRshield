"""Subprocess worker sandbox with sanitized env, wall-clock timeout, and tree kill-switch."""

import contextlib
import os
import signal
import subprocess
import time
from pathlib import Path

from tirai.contracts.common import BudgetLimits
from tirai.contracts.engine import WorkerInvocation
from tirai.ports.sandbox import CancelCheck, SandboxResult

# Only benign OS bootstrap variables are forwarded from parent env by default.
# User profile/config directories (HOME, USERPROFILE, APPDATA, LOCALAPPDATA) are
# redirected into an isolated per-execution sandbox directory (D10 fix).
_SAFE_BASE_ENV_KEYS = (
    "PATH",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
    "PYTHONIOENCODING",
    "PYTHONUTF8",
)


def build_sanitized_env(
    env_overrides: dict[str, str], sandbox_home: Path | None = None
) -> dict[str, str]:
    """Construct a minimal subprocess environment without leaking core or ambient credentials."""
    env: dict[str, str] = {}
    for key in _SAFE_BASE_ENV_KEYS:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    if sandbox_home is not None:
        home_str = str(sandbox_home)
        for key in (
            "HOME",
            "USERPROFILE",
            "APPDATA",
            "LOCALAPPDATA",
            "XDG_CONFIG_HOME",
            "XDG_CACHE_HOME",
        ):
            env[key] = home_str
    env.setdefault("PYTHONUTF8", "1")
    env.setdefault("PYTHONIOENCODING", "utf-8")
    env.update(env_overrides)
    return env


def _terminate_process_tree(proc: subprocess.Popen[bytes]) -> None:
    """Terminate the worker and its child processes cleanly across Windows and POSIX."""
    if proc.poll() is not None:
        return
    if os.name == "nt":
        with contextlib.suppress(OSError):
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=10,
            )
    else:
        with contextlib.suppress(ProcessLookupError, OSError):
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            with contextlib.suppress(ProcessLookupError, OSError):
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    with contextlib.suppress(OSError, subprocess.TimeoutExpired):
        proc.wait(timeout=5.0)


class SubprocessSandbox:
    """Executes engine workers out-of-process with hard timeouts and cooperative kill-switch."""

    def __init__(self, poll_interval_seconds: float = 0.25) -> None:
        self._poll_interval = poll_interval_seconds

    def run(
        self,
        invocation: WorkerInvocation,
        *,
        env_overrides: dict[str, str],
        budget: BudgetLimits,
        log_dir: Path,
        cancel_check: CancelCheck | None = None,
    ) -> SandboxResult:
        log_dir.mkdir(parents=True, exist_ok=True)
        sandbox_home = log_dir / "_sandbox_home"
        sandbox_home.mkdir(parents=True, exist_ok=True)
        stdout_path = log_dir / "worker.stdout.log"
        stderr_path = log_dir / "worker.stderr.log"
        effective_timeout = min(invocation.timeout_seconds, budget.max_wall_seconds)
        env = build_sanitized_env(env_overrides, sandbox_home=sandbox_home)

        creationflags = 0
        start_new_session = False
        if os.name == "nt":
            creationflags = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            start_new_session = True

        started = time.monotonic()
        timed_out = False
        budget_stopped = False
        cancelled = False

        with (
            stdout_path.open("wb") as out_f,
            stderr_path.open("wb") as err_f,
        ):
            proc = subprocess.Popen(
                invocation.argv,
                cwd=invocation.cwd,
                env=env,
                stdout=out_f,
                stderr=err_f,
                creationflags=creationflags,
                start_new_session=start_new_session,
            )
            while proc.poll() is None:
                elapsed = time.monotonic() - started
                if elapsed >= effective_timeout:
                    timed_out = True
                    _terminate_process_tree(proc)
                    break
                if cancel_check is not None:
                    should_stop, reason = cancel_check.should_stop()
                    if should_stop:
                        if "budget" in reason.lower() or "max_" in reason.lower():
                            budget_stopped = True
                        else:
                            cancelled = True
                        _terminate_process_tree(proc)
                        break
                time.sleep(self._poll_interval)

            exit_code = proc.returncode if proc.returncode is not None else -1

        elapsed_total = round(time.monotonic() - started, 4)
        return SandboxResult(
            exit_code=exit_code,
            stdout_path=stdout_path,
            stderr_path=stderr_path,
            elapsed_seconds=elapsed_total,
            timed_out=timed_out,
            budget_stopped=budget_stopped,
            cancelled=cancelled,
        )
