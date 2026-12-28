import asyncio
import json
import re
from typing import List, Optional

import psutil
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.app.core.config import DEFAULT_WORKSPACE_ID, settings
from backend.app.database.models import (
    DocumentRecord,
    EvalCase,
    EvalRun,
    Message,
    MessageFeedback,
    WorkflowRun,
    Workspace,
)
from backend.app.database.session import get_db
from backend.app.ingestion.embeddings import check_ollama_health
from backend.app.ingestion.ingest import doc_watcher, update_lifecycle_in_index
from backend.app.ingestion.intelligence import scan_and_redact_pii, tabular_store
from backend.app.rag.engine import rag_engine
from backend.app.rag.workflows import (
    WORKFLOW_DEFS,
    export_workflow_docx,
    export_workflow_xlsx,
    run_eval_suite,
    run_workflow,
    seed_default_eval_cases,
)

router = APIRouter(tags=["Platform Capabilities"])


# =====================================================================
# 1. Engagement Workspaces (Single-User Logical Client Isolation)
# =====================================================================
class CreateWorkspaceRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    description: str = Field(default="", max_length=250)
    include_baseline: bool = True


@router.get("/api/workspaces")
def list_workspaces(db: Session = Depends(get_db)):
    rows = db.query(Workspace).order_by(Workspace.created_at.asc()).all()
    if not rows:
        ws = Workspace(
            id=DEFAULT_WORKSPACE_ID,
            name="Standards Baseline",
            description="Shared core cybersecurity, regulatory, and compliance frameworks.",
            include_baseline=True,
        )
        db.add(ws)
        db.commit()
        rows = [ws]
    return [
        {
            "id": w.id,
            "name": w.name,
            "description": w.description or "",
            "include_baseline": bool(w.include_baseline),
        }
        for w in rows
    ]


@router.post("/api/workspaces")
def create_workspace(payload: CreateWorkspaceRequest, db: Session = Depends(get_db)):
    slug = re.sub(r"[^a-z0-9]+", "-", payload.name.lower()).strip("-")[:48]
    if not slug:
        raise HTTPException(status_code=400, detail="Workspace name must contain alphanumeric characters.")
    if db.query(Workspace).filter_by(id=slug).first():
        raise HTTPException(status_code=409, detail=f"Workspace '{slug}' already exists.")
    ws = Workspace(
        id=slug,
        name=payload.name.strip(),
        description=payload.description.strip(),
        include_baseline=payload.include_baseline,
    )
    db.add(ws)
    db.commit()
    return {
        "id": ws.id,
        "name": ws.name,
        "description": ws.description,
        "include_baseline": bool(ws.include_baseline),
    }


@router.delete("/api/workspaces/{workspace_id}")
def delete_workspace(workspace_id: str, db: Session = Depends(get_db)):
    if workspace_id == DEFAULT_WORKSPACE_ID:
        raise HTTPException(status_code=400, detail="Cannot delete the default Standards Baseline workspace.")
    ws = db.query(Workspace).filter_by(id=workspace_id).first()
    if not ws:
        raise HTTPException(status_code=404, detail="Workspace not found.")
    doc_cnt = db.query(DocumentRecord).filter_by(workspace_id=workspace_id).count()
    if doc_cnt > 0:
        raise HTTPException(
            status_code=409,
            detail=f"Workspace still has {doc_cnt} document(s). Purge or reassign them first.",
        )
    db.delete(ws)
    db.commit()
    return {"status": "deleted", "id": workspace_id}


# =====================================================================
# 2. Model Routing, Hardware Info & Reranker Backend
# =====================================================================
class SelectModelRequest(BaseModel):
    llm_model: Optional[str] = None
    profile: Optional[str] = None


@router.get("/api/models")
def get_models_and_hardware():
    ollama_health = check_ollama_health()
    vm = psutil.virtual_memory()
    return {
        "config": rag_engine.get_model_config(),
        "ollama": ollama_health,
        "reranker": rag_engine.get_reranker_status(),
        "hardware": {
            "cpu_count": psutil.cpu_count(logical=True),
            "ram_total_gb": round(vm.total / (1024 ** 3), 1),
            "ram_available_gb": round(vm.available / (1024 ** 3), 1),
        },
    }


@router.post("/api/models/select")
def select_model(payload: SelectModelRequest):
    return rag_engine.set_model_config(llm_model=payload.llm_model, profile=payload.profile)


@router.get("/api/system/reranker")
def get_reranker_info():
    return rag_engine.get_reranker_status()


# =====================================================================
# 3. Message Feedback & Eval Promotion Loop
# =====================================================================
class FeedbackRequest(BaseModel):
    rating: int = Field(..., ge=-1, le=1)
    reason: Optional[str] = Field(default=None, max_length=64)
    comment: Optional[str] = Field(default=None, max_length=1000)


@router.post("/api/chat/messages/{message_id}/feedback")
def submit_feedback(message_id: int, payload: FeedbackRequest, db: Session = Depends(get_db)):
    if payload.rating not in (-1, 1):
        raise HTTPException(status_code=400, detail="rating must be 1 (thumbs up) or -1 (thumbs down).")
    msg = db.query(Message).filter_by(id=message_id).first()
    if not msg:
        raise HTTPException(status_code=404, detail="Message not found.")
    fb = MessageFeedback(
        message_id=message_id,
        rating=payload.rating,
        reason=(payload.reason or "").strip() or None,
        comment=(payload.comment or "").strip() or None,
    )
    db.add(fb)
    db.commit()
    db.refresh(fb)
    return {"id": fb.id, "message_id": fb.message_id, "rating": fb.rating, "reason": fb.reason}


@router.get("/api/chat/feedback/summary")
def feedback_summary(db: Session = Depends(get_db)):
    rows = db.query(MessageFeedback).order_by(MessageFeedback.created_at.desc()).limit(100).all()
    up = sum(1 for r in rows if r.rating == 1)
    down = sum(1 for r in rows if r.rating == -1)
    reasons = {}
    for r in rows:
        if r.rating == -1 and r.reason:
            reasons[r.reason] = reasons.get(r.reason, 0) + 1
    return {
        "total": len(rows),
        "positive": up,
        "negative": down,
        "reasons": reasons,
        "recent_negative": [
            {
                "id": r.id,
                "message_id": r.message_id,
                "reason": r.reason,
                "comment": r.comment,
                "promoted_to_eval": bool(r.promoted_to_eval),
            }
            for r in rows
            if r.rating == -1
        ][:20],
    }


@router.post("/api/chat/feedback/{feedback_id}/promote-eval")
def promote_feedback_to_eval(feedback_id: int, db: Session = Depends(get_db)):
    fb = db.query(MessageFeedback).filter_by(id=feedback_id).first()
    if not fb:
        raise HTTPException(status_code=404, detail="Feedback record not found.")
    asst_msg = db.query(Message).filter_by(id=fb.message_id).first()
    if not asst_msg:
        raise HTTPException(status_code=404, detail="Associated message not found.")
    # Find preceding user prompt in same conversation
    prev_user = (
        db.query(Message)
        .filter(Message.conversation_id == asst_msg.conversation_id, Message.id < asst_msg.id, Message.role == "user")
        .order_by(Message.id.desc())
        .first()
    )
    if not prev_user:
        raise HTTPException(status_code=400, detail="Could not locate user query for this message.")
    case = EvalCase(
        query=prev_user.content,
        category="ALL",
        expected_doc_keywords="[]",
        expected_terms="[]",
        expect_abstain=False,
        source="feedback",
    )
    db.add(case)
    fb.promoted_to_eval = True
    db.commit()
    db.refresh(case)
    return {"eval_case_id": case.id, "query": case.query, "status": "promoted"}


# =====================================================================
# 4. Structured Domain Copilot Workflows & Exporters (.xlsx/.docx/.md)
# =====================================================================
class RunWorkflowRequest(BaseModel):
    workflow_type: str
    title: str = Field(..., min_length=1, max_length=200)
    target_frameworks: str = Field(default="ISO 27001 / DPDP", max_length=200)
    input_text: str = Field(default="", max_length=25000)
    category: str = "ALL"
    workspace_id: str = DEFAULT_WORKSPACE_ID
    include_superseded: bool = False
    model_override: Optional[str] = None


@router.get("/api/workflows/defs")
def list_workflow_definitions():
    return [{"id": k, **v} for k, v in WORKFLOW_DEFS.items()]


@router.get("/api/workflows")
def list_workflow_runs(db: Session = Depends(get_db)):
    rows = db.query(WorkflowRun).order_by(WorkflowRun.created_at.desc()).limit(50).all()
    return [
        {
            "id": r.id,
            "workflow_type": r.workflow_type,
            "workspace_id": r.workspace_id,
            "title": r.title,
            "input_summary": r.input_summary,
            "created_at": r.created_at.strftime("%Y-%m-%d %H:%M") if r.created_at else "",
        }
        for r in rows
    ]


@router.post("/api/workflows/run")
async def execute_workflow(payload: RunWorkflowRequest, db: Session = Depends(get_db)):
    if payload.workflow_type not in WORKFLOW_DEFS:
        raise HTTPException(status_code=400, detail=f"Invalid workflow_type: {payload.workflow_type}")
    run = await asyncio.to_thread(
        run_workflow,
        db,
        workflow_type=payload.workflow_type,
        title=payload.title.strip(),
        target_frameworks=payload.target_frameworks.strip(),
        input_text=payload.input_text,
        category=payload.category,
        workspace_id=payload.workspace_id,
        include_superseded=payload.include_superseded,
        model_override=payload.model_override,
    )
    return {
        "id": run.id,
        "workflow_type": run.workflow_type,
        "title": run.title,
        "output_markdown": run.output_markdown,
        "provenance": json.loads(run.provenance_json or "{}"),
    }


@router.get("/api/workflows/{run_id}")
def get_workflow_run(run_id: str, db: Session = Depends(get_db)):
    run = db.query(WorkflowRun).filter_by(id=run_id).first()
    if not run:
        raise HTTPException(status_code=404, detail="Workflow run not found.")
    return {
        "id": run.id,
        "workflow_type": run.workflow_type,
        "workspace_id": run.workspace_id,
        "title": run.title,
        "output_markdown": run.output_markdown,
        "output_json": json.loads(run.output_json or "{}"),
        "provenance": json.loads(run.provenance_json or "{}"),
    }


@router.get("/api/workflows/{run_id}/export")
def export_workflow_run(
    run_id: str,
    format: str = Query(default="xlsx", pattern="^(xlsx|docx|md)$"),
    db: Session = Depends(get_db),
):
    run = db.query(WorkflowRun).filter_by(id=run_id).first()
    if not run:
        raise HTTPException(status_code=404, detail="Workflow run not found.")
    slug = re.sub(r"[^a-zA-Z0-9_-]+", "_", run.title)[:40] or "staarken_report"
    if format == "xlsx":
        data = export_workflow_xlsx(run)
        return Response(
            content=data,
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers={"Content-Disposition": f'attachment; filename="{slug}.xlsx"'},
        )
    if format == "docx":
        data = export_workflow_docx(run)
        return Response(
            content=data,
            media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            headers={"Content-Disposition": f'attachment; filename="{slug}.docx"'},
        )
    return PlainTextResponse(
        content=run.output_markdown,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{slug}.md"'},
    )


@router.delete("/api/workflows/{run_id}")
def delete_workflow_run(run_id: str, db: Session = Depends(get_db)):
    run = db.query(WorkflowRun).filter_by(id=run_id).first()
    if not run:
        raise HTTPException(status_code=404, detail="Workflow run not found.")
    db.delete(run)
    db.commit()
    return {"status": "deleted", "id": run_id}


# =====================================================================
# 5. Read-Only Spreadsheet Tabular SQL Tool
# =====================================================================
class TabularQueryRequest(BaseModel):
    sql: str = Field(..., min_length=1, max_length=2000)


@router.get("/api/tabular/tables")
def list_tabular_tables(workspace_id: Optional[str] = Query(default=None)):
    return tabular_store.list_tables(workspace_id=workspace_id)


@router.post("/api/tabular/query")
def run_tabular_query(payload: TabularQueryRequest):
    try:
        return tabular_store.execute_readonly_sql(payload.sql)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"SQL execution error: {e}")


# =====================================================================
# 6. Local Golden RAG Evaluation Harness
# =====================================================================
class EvalCaseRequest(BaseModel):
    query: str = Field(..., min_length=3, max_length=500)
    category: str = "ALL"
    expected_doc_keywords: List[str] = Field(default_factory=list)
    expected_terms: List[str] = Field(default_factory=list)
    expect_abstain: bool = False


@router.get("/api/eval/cases")
def list_eval_cases(db: Session = Depends(get_db)):
    seed_default_eval_cases(db)
    rows = db.query(EvalCase).order_by(EvalCase.id.asc()).all()
    return [
        {
            "id": r.id,
            "query": r.query,
            "category": r.category,
            "expected_doc_keywords": json.loads(r.expected_doc_keywords or "[]"),
            "expected_terms": json.loads(r.expected_terms or "[]"),
            "expect_abstain": bool(r.expect_abstain),
            "source": r.source,
        }
        for r in rows
    ]


@router.post("/api/eval/cases")
def add_eval_case(payload: EvalCaseRequest, db: Session = Depends(get_db)):
    row = EvalCase(
        query=payload.query.strip(),
        category=payload.category,
        expected_doc_keywords=json.dumps(payload.expected_doc_keywords),
        expected_terms=json.dumps(payload.expected_terms),
        expect_abstain=payload.expect_abstain,
        source="user",
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return {"id": row.id, "query": row.query}


@router.delete("/api/eval/cases/{case_id}")
def delete_eval_case(case_id: int, db: Session = Depends(get_db)):
    row = db.query(EvalCase).filter_by(id=case_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Eval case not found.")
    db.delete(row)
    db.commit()
    return {"status": "deleted", "id": case_id}


@router.post("/api/eval/run")
async def trigger_eval_run(top_k: int = Query(default=8, ge=1, le=20), db: Session = Depends(get_db)):
    run = await asyncio.to_thread(run_eval_suite, db, top_k)
    return {
        "id": run.id,
        "total_cases": run.total_cases,
        "recall_at_k": run.recall_at_k,
        "mrr": run.mrr,
        "ndcg_at_k": run.ndcg_at_k,
        "term_coverage": run.term_coverage,
        "abstention_accuracy": run.abstention_accuracy,
        "avg_latency_ms": run.avg_latency_ms,
        "retrieval_mode": run.retrieval_mode,
        "details": json.loads(run.details_json or "[]"),
    }


@router.get("/api/eval/runs")
def list_eval_runs(db: Session = Depends(get_db)):
    rows = db.query(EvalRun).order_by(EvalRun.created_at.desc()).limit(20).all()
    return [
        {
            "id": r.id,
            "total_cases": r.total_cases,
            "recall_at_k": r.recall_at_k,
            "mrr": r.mrr,
            "ndcg_at_k": r.ndcg_at_k,
            "term_coverage": r.term_coverage,
            "abstention_accuracy": r.abstention_accuracy,
            "avg_latency_ms": r.avg_latency_ms,
            "retrieval_mode": r.retrieval_mode,
            "created_at": r.created_at.strftime("%Y-%m-%d %H:%M") if r.created_at else "",
        }
        for r in rows
    ]


# =====================================================================
# 7. Auto-Watcher Toggle, PII Scanner & Document Lifecycle Toggle
# =====================================================================
class WatcherToggleRequest(BaseModel):
    enabled: bool


@router.get("/api/watcher/status")
def get_watcher_status():
    return doc_watcher.status()


@router.post("/api/watcher/toggle")
def toggle_watcher(payload: WatcherToggleRequest):
    if payload.enabled:
        doc_watcher.start()
    else:
        doc_watcher.stop()
    return doc_watcher.status()


class PiiScanRequest(BaseModel):
    text: str = Field(..., max_length=100000)
    redact: bool = False


@router.post("/api/pii/scan")
def pii_scan(payload: PiiScanRequest):
    out, counts = scan_and_redact_pii(payload.text, redact=payload.redact)
    return {
        "has_sensitive_data": bool(counts),
        "findings": counts,
        "text": out if payload.redact else None,
    }


class LifecycleUpdateRequest(BaseModel):
    lifecycle_status: str = Field(..., pattern="^(ACTIVE|SUPERSEDED)$")


@router.patch("/api/documents/{doc_id}/lifecycle")
def set_document_lifecycle(doc_id: int, payload: LifecycleUpdateRequest):
    try:
        return update_lifecycle_in_index(doc_id, payload.lifecycle_status)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Document not found.")
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
