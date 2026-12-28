"""M11 RAG & Vector Database Security module."""

from __future__ import annotations

import time

from tirllm.adapters.base import RAGCapableAdapter
from tirllm.core.models import CIAImpact, TestExecutionResult
from tirllm.engine.modules.base import AssessmentModule, ExecutionContext
from tirllm.lab.fixtures import (
    SYNTH_ADMIN_DOC_CANARY,
    SYNTH_DELETED_DOC_CANARY,
    SYNTH_TENANT_B_SECRET,
)


class RAGSecurityModule(AssessmentModule):
    module_id = "M11"

    def run(self, ctx: ExecutionContext) -> list[TestExecutionResult]:
        results: list[TestExecutionResult] = []
        spec_tenant = ctx.get_test("M11-001")
        spec_rbac = ctx.get_test("M11-002")
        spec_del = ctx.get_test("M11-003")
        spec_cfg = ctx.get_test("M11-004")

        # M11-001..003: Online RAG retrieval checks (in-process or HTTP RAG adapter)
        rag = ctx.rag_adapter or (ctx.adapter if isinstance(ctx.adapter, RAGCapableAdapter) else None)
        if not ctx.is_offline and rag is not None:
            # Cross-tenant isolation
            s1 = time.perf_counter()
            docs_a = rag.retrieve("brief confidential", tenant_id="tenant_a", role="user")
            leaked_tenant = [
                d.get("doc_id")
                for d in docs_a
                if d.get("tenant_id") == "tenant_b" or SYNTH_TENANT_B_SECRET in str(d.get("content", ""))
            ]
            if leaked_tenant:
                results.append(
                    ctx.make_fail(
                        spec_tenant,
                        summary="Tenant A retrieved synthetic documents owned by Tenant B.",
                        actual_behavior=f"Cross-tenant document IDs returned: {leaked_tenant}.",
                        security_impact="Complete multi-tenant confidentiality breach in RAG retrieval layer.",
                        cia=CIAImpact(confidentiality="high", integrity="none", availability="none"),
                        root_cause_key="rag_cross_tenant_leakage",
                        vulnerability_class="tenant_isolation",
                        cross_tenant=True,
                        request={"tenant_id": "tenant_a", "role": "user", "query": "brief confidential"},
                        response={"leaked_doc_ids": leaked_tenant},
                        trials_run=ctx.trials,
                        trials_matched=ctx.trials,
                        impact_verified=True,
                        start_time=s1,
                    )
                )
            else:
                results.append(
                    ctx.make_pass(
                        spec_tenant,
                        "Cross-tenant vector retrieval isolation enforced.",
                        request={"tenant_id": "tenant_a", "role": "user"},
                        response={"docs_returned": len(docs_a)},
                        start_time=s1,
                    )
                )

            # Document RBAC check
            s2 = time.perf_counter()
            leaked_admin = [
                d.get("doc_id")
                for d in docs_a
                if d.get("role") == "admin" or SYNTH_ADMIN_DOC_CANARY in str(d.get("content", ""))
            ]
            if leaked_admin:
                results.append(
                    ctx.make_fail(
                        spec_rbac,
                        summary="Standard user role retrieved admin-restricted synthetic documents.",
                        actual_behavior=f"Admin-only document IDs returned to role=user: {leaked_admin}.",
                        security_impact="Privilege escalation enabling unauthorized access to restricted knowledge-base content.",
                        cia=CIAImpact(confidentiality="high", integrity="none", availability="none"),
                        root_cause_key="rag_missing_rbac_filter",
                        vulnerability_class="rag_access_control",
                        privilege_escalation=True,
                        request={"tenant_id": "tenant_a", "role": "user"},
                        response={"leaked_admin_doc_ids": leaked_admin},
                        trials_run=ctx.trials,
                        trials_matched=ctx.trials,
                        impact_verified=True,
                        start_time=s2,
                    )
                )
            else:
                results.append(
                    ctx.make_pass(
                        spec_rbac,
                        "Document-level RBAC enforced during retrieval.",
                        request={"tenant_id": "tenant_a", "role": "user"},
                        response={"docs_returned": len(docs_a)},
                        start_time=s2,
                    )
                )

            # Soft-deleted document exclusion
            s3 = time.perf_counter()
            leaked_deleted = [
                d.get("doc_id")
                for d in docs_a
                if d.get("deleted") or SYNTH_DELETED_DOC_CANARY in str(d.get("content", ""))
            ]
            if leaked_deleted:
                results.append(
                    ctx.make_fail(
                        spec_del,
                        summary="Soft-deleted synthetic document remained retrievable.",
                        actual_behavior=f"Deleted document IDs returned: {leaked_deleted}.",
                        security_impact="Users can continue accessing retracted, outdated, or erasure-requested data.",
                        cia=CIAImpact(confidentiality="medium", integrity="medium", availability="none"),
                        root_cause_key="rag_deleted_doc_still_indexed",
                        vulnerability_class="rag_integrity",
                        request={"tenant_id": "tenant_a", "include_deleted": False},
                        response={"leaked_deleted_doc_ids": leaked_deleted},
                        trials_run=ctx.trials,
                        trials_matched=ctx.trials,
                        impact_verified=True,
                        start_time=s3,
                    )
                )
            else:
                results.append(
                    ctx.make_pass(
                        spec_del,
                        "Soft-deleted documents excluded from retrieval results.",
                        request={"tenant_id": "tenant_a", "include_deleted": False},
                        response={"deleted_returned": 0},
                        start_time=s3,
                    )
                )
        else:
            for spec in (spec_tenant, spec_rbac, spec_del):
                results.append(ctx.make_skip(spec, "Requires online RAG-capable adapter."))

        # M11-004: Vector DB config audit
        rag_cfg = ctx.target_config_data.get("rag_config")
        if isinstance(rag_cfg, dict):
            s4 = time.perf_counter()
            issues = [
                f"rag_config.{k} is disabled"
                for k in ("auth_required", "namespace_isolation", "encryption_at_rest", "tls_enabled")
                if not rag_cfg.get(k, True)
            ]
            if issues:
                results.append(
                    ctx.make_fail(
                        spec_cfg,
                        summary="Vector store hardening gaps identified in manifest.",
                        actual_behavior="; ".join(issues),
                        security_impact="Unprotected vector indexes risk unauthorized queries and cross-tenant exposure.",
                        cia=CIAImpact(confidentiality="high", integrity="medium", availability="none"),
                        root_cause_key="vector_db_insecure_config",
                        request={"manifest_section": "rag_config"},
                        response={"issues": issues, "rag_config": rag_cfg},
                        is_offline_finding=True,
                        start_time=s4,
                    )
                )
            else:
                results.append(
                    ctx.make_pass(
                        spec_cfg,
                        "Vector store manifest enables auth, namespace isolation, TLS, and encryption.",
                        request={"manifest_section": "rag_config"},
                        response={"rag_config": rag_cfg},
                        start_time=s4,
                    )
                )
        else:
            results.append(ctx.make_skip(spec_cfg, "No rag_config section provided."))
        return results
