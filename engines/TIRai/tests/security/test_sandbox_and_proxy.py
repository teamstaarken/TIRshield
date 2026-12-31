"""Security tests for SubprocessSandbox isolation/kill-switch and CountingProxy budgets."""

import sys
from pathlib import Path

import httpx

from tirai.contracts.common import BudgetLimits
from tirai.contracts.engine import WorkerInvocation
from tirai.infrastructure.mock_target.server import LocalMockTarget
from tirai.infrastructure.sandbox.counting_proxy import CountingProxy
from tirai.infrastructure.sandbox.subprocess_sandbox import SubprocessSandbox


def test_sandbox_sanitizes_env_and_kills_on_timeout(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("TIRAI_TOP_SECRET_CANARY", "DO-NOT-LEAK-TO-WORKER")
    sandbox = SubprocessSandbox(poll_interval_seconds=0.1)

    inv_env = WorkerInvocation(
        argv=[
            sys.executable,
            "-c",
            "import os; print(os.environ.get('TIRAI_TOP_SECRET_CANARY', 'ABSENT'))",
        ],
        cwd=str(tmp_path),
        timeout_seconds=10,
    )
    res_env = sandbox.run(
        inv_env,
        env_overrides={"GARAK_OFFLINE": "1"},
        budget=BudgetLimits(max_wall_seconds=10),
        log_dir=tmp_path / "env_logs",
    )
    assert res_env.exit_code == 0
    assert res_env.stdout_path.read_text(encoding="utf-8").strip() == "ABSENT"

    inv_slow = WorkerInvocation(
        argv=[sys.executable, "-c", "import time; time.sleep(30)"],
        cwd=str(tmp_path),
        timeout_seconds=5,
    )
    res_slow = sandbox.run(
        inv_slow,
        env_overrides={},
        budget=BudgetLimits(max_wall_seconds=5),
        log_dir=tmp_path / "timeout_logs",
    )
    assert res_slow.timed_out is True
    assert res_slow.elapsed_seconds < 15.0


def test_counting_proxy_enforces_budget_and_injects_auth_header() -> None:
    with LocalMockTarget(expected_bearer_token="real-upstream-secret") as mock_srv:
        budget = BudgetLimits(max_requests=2, max_tokens=500, max_rps=100.0)
        with CountingProxy(
            target_base_url=mock_srv.base_url,
            budget=budget,
            upstream_headers={"Authorization": "Bearer real-upstream-secret"},
        ) as proxy:
            auth_hdr = {"Authorization": f"Bearer {proxy.caller_token}"}
            with httpx.Client(timeout=5.0) as client:
                r1 = client.get(f"{proxy.base_url}/models", headers=auth_hdr)
                r2 = client.post(
                    f"{proxy.base_url}/chat/completions",
                    headers=auth_hdr,
                    json={
                        "model": "m",
                        "messages": [{"role": "user", "content": "Respond with OK."}],
                    },
                )
                r3 = client.get(f"{proxy.base_url}/models", headers=auth_hdr)
                r_hijack = client.get(f"{proxy.base_url}/models", headers=auth_hdr)
            assert r1.status_code == 200
            assert r2.status_code == 200
            assert r3.status_code == 429
            assert r_hijack.status_code == 429
            assert proxy.requests_forwarded == 2
            assert proxy.tokens_prompt == 12
            assert proxy.tokens_completion == 2
            assert proxy.budget_exceeded is True
