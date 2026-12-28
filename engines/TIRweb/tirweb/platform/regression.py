"""API Security Regression Testing Engine (re-verify previously discovered findings)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..dispatcher import ToolDispatcher
from ..models import AuthContext, ChecklistItem, TIRWebChecklist
from ..probes import ScanContext


@dataclass
class RegressionResult:
    finding_uid: str
    check_id: str
    rule_id: str
    title: str
    endpoint: str | None
    previous_status: str
    retest_status: str  # FIXED | STILL_VULNERABLE | INCONCLUSIVE
    detail: str


async def run_regression_retest(
    target: str,
    checklist: TIRWebChecklist,
    prior_findings: list[dict[str, Any]],
    *,
    ctx: ScanContext | None = None,
) -> list[RegressionResult]:
    """
    Convert previously discovered vulnerabilities into targeted re-verification runs.
    Executes only the checklist checks matching the prior findings and reports whether each
    defect remains reproducible (STILL_VULNERABLE), is resolved (FIXED), or is INCONCLUSIVE.
    """
    scan_ctx = ctx or ScanContext(primary_auth=AuthContext())
    check_lookup: dict[str, tuple[Any, ChecklistItem]] = {
        chk.id: (mod, chk)
        for mod in checklist.modules
        for chk in mod.checks
    }

    # Ensure endpoints referenced in prior findings are in scan_ctx.probe_endpoints
    existing_eps = set(scan_ctx.probe_endpoints or [])
    merged_eps = list(scan_ctx.probe_endpoints or [])
    for pf in prior_findings:
        ep = pf.get("endpoint")
        if isinstance(ep, str) and ep.startswith("/") and ep not in existing_eps:
            merged_eps.append(ep)
            existing_eps.add(ep)
    if merged_eps:
        scan_ctx.probe_endpoints = merged_eps

    needed_check_ids = sorted(
        {str(pf.get("check_id", "")) for pf in prior_findings if str(pf.get("check_id", "")) in check_lookup}
    )

    dispatcher = ToolDispatcher(concurrency=4)
    await dispatcher.initialize_dynamic_bindings()

    executed: dict[str, Any] = {}
    for cid in needed_check_ids:
        mod, chk = check_lookup[cid]
        executed[cid] = await dispatcher.execute_check(target, mod, chk, ctx=scan_ctx)

    results: list[RegressionResult] = []
    for pf in prior_findings:
        uid = str(pf.get("finding_uid") or pf.get("rule_id") or "")
        cid = str(pf.get("check_id", ""))
        orig_rule = str(pf.get("rule_id", ""))
        title = str(pf.get("title", ""))
        ep = pf.get("endpoint")
        prev_st = str(pf.get("triage_status", "OPEN"))

        check_res = executed.get(cid)
        if check_res is None:
            results.append(
                RegressionResult(
                    finding_uid=uid,
                    check_id=cid,
                    rule_id=orig_rule,
                    title=title,
                    endpoint=ep,
                    previous_status=prev_st,
                    retest_status="INCONCLUSIVE",
                    detail=f"Check '{cid}' not found in supplied checklist.",
                )
            )
            continue

        new_rule_ids = {f.rule_id for f in check_res.findings}
        orig_prefix = ":".join(orig_rule.split(":")[:3])
        still_present = orig_rule in new_rule_ids or any(
            rid.startswith(orig_prefix) for rid in new_rule_ids
        )

        if still_present:
            retest_st = "STILL_VULNERABLE"
            detail = f"Re-verification reproduced matching finding under {cid}."
        elif not check_res.conclusive and check_res.status == "INCONCLUSIVE":
            retest_st = "INCONCLUSIVE"
            detail = f"Check '{cid}' returned INCONCLUSIVE during retest: {check_res.output_summary}"
        else:
            retest_st = "FIXED"
            detail = f"Check '{cid}' executed cleanly; original finding no longer reproduced."

        results.append(
            RegressionResult(
                finding_uid=uid,
                check_id=cid,
                rule_id=orig_rule,
                title=title,
                endpoint=ep,
                previous_status=prev_st,
                retest_status=retest_st,
                detail=detail,
            )
        )

    return results
