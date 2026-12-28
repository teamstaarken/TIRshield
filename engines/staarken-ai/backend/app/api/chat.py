import asyncio
import json
import uuid
from typing import AsyncGenerator, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.app.core.config import DEFAULT_WORKSPACE_ID
from backend.app.database.models import CitationRecord, Conversation, Message, utc_now
from backend.app.database.session import SessionLocal, get_db
from backend.app.ingestion.intelligence import scan_and_redact_pii
from backend.app.rag.engine import rag_engine

router = APIRouter(prefix="/api/chat", tags=["Chat"])


class ChatRequest(BaseModel):
    query: str
    conversation_id: Optional[str] = None
    category: Optional[str] = "ALL"
    workspace_id: Optional[str] = DEFAULT_WORKSPACE_ID
    include_superseded: Optional[bool] = None
    model_override: Optional[str] = None
    top_k: Optional[int] = Field(default=None, ge=1, le=20)


class RenameConversationRequest(BaseModel):
    title: str = Field(..., min_length=1, max_length=120)


class Citation(BaseModel):
    source_id: str
    document_name: str
    relative_path: Optional[str] = ""
    category: Optional[str] = "General"
    standard: Optional[str] = ""
    version_year: Optional[int] = None
    clause_id: Optional[str] = ""
    page_number: int
    section: Optional[str] = ""
    score: float
    raw_score: Optional[float] = None
    excerpt: Optional[str] = ""


class ChatResponse(BaseModel):
    conversation_id: str
    message_id: Optional[int] = None
    answer: str
    citations: List[Citation]
    evidence_strength: str
    retrieval_mode: Optional[str] = None
    rewritten_query: Optional[str] = None
    verification: Optional[dict] = None
    provenance: Optional[dict] = None
    trace: Optional[dict] = None


def _get_or_create_conversation(
    db: Session, conv_id: Optional[str], title_seed: str, workspace_id: str
) -> str:
    if not conv_id:
        new_id = str(uuid.uuid4())
        db.add(Conversation(id=new_id, title=title_seed[:60], workspace_id=workspace_id, updated_at=utc_now()))
        db.commit()
        return new_id

    conv = db.query(Conversation).filter_by(id=conv_id).first()
    if not conv:
        db.add(Conversation(id=conv_id, title=title_seed[:60], workspace_id=workspace_id, updated_at=utc_now()))
        db.commit()
    return conv_id


def _load_history(db: Session, conv_id: str) -> List[dict]:
    past_messages = (
        db.query(Message)
        .filter_by(conversation_id=conv_id)
        .order_by(Message.created_at.asc(), Message.id.asc())
        .all()
    )
    return [{"role": m.role, "content": m.content} for m in past_messages]


@router.get("/conversations")
def get_conversations(workspace_id: Optional[str] = Query(default=None), db: Session = Depends(get_db)):
    q = db.query(Conversation)
    if workspace_id and workspace_id.upper() != "ALL":
        q = q.filter(
            (Conversation.workspace_id == workspace_id) | (Conversation.workspace_id.is_(None))
        )
    convs = q.order_by(Conversation.updated_at.desc()).limit(100).all()
    return [
        {
            "id": c.id,
            "title": c.title or "New Chat",
            "workspace_id": c.workspace_id or DEFAULT_WORKSPACE_ID,
            "updated_at": c.updated_at.strftime("%b %d, %H:%M") if c.updated_at else "",
        }
        for c in convs
    ]


@router.get("/conversations/{conversation_id}")
def get_conversation_messages(conversation_id: str, db: Session = Depends(get_db)):
    conv = db.query(Conversation).filter_by(id=conversation_id).first()
    if not conv:
        raise HTTPException(status_code=404, detail="Conversation not found")

    messages = (
        db.query(Message)
        .filter_by(conversation_id=conversation_id)
        .order_by(Message.created_at.asc(), Message.id.asc())
        .all()
    )

    history = []
    for msg in messages:
        citations = []
        if msg.role == "assistant":
            citations = [
                {
                    "source_id": c.source_id,
                    "document_name": c.document_name,
                    "category": c.category or "General",
                    "page_number": c.page_number,
                    "score": c.score,
                    "excerpt": c.excerpt or "",
                    "standard": c.standard or "",
                    "clause_id": c.clause_id or "",
                    "version_year": c.version_year,
                }
                for c in msg.citations
            ]
        history.append({
            "id": msg.id,
            "role": msg.role,
            "content": msg.content,
            "evidence_strength": msg.evidence_strength,
            "citations": citations,
            "trace": json.loads(msg.trace_json) if msg.trace_json else None,
            "verification": json.loads(msg.verification_json) if msg.verification_json else None,
            "provenance": json.loads(msg.provenance_json) if msg.provenance_json else None,
        })

    return {
        "conversation_id": conv.id,
        "title": conv.title,
        "workspace_id": conv.workspace_id or DEFAULT_WORKSPACE_ID,
        "messages": history,
    }


@router.patch("/conversations/{conversation_id}")
def rename_conversation(
    conversation_id: str,
    payload: RenameConversationRequest,
    db: Session = Depends(get_db),
):
    conv = db.query(Conversation).filter_by(id=conversation_id).first()
    if not conv:
        raise HTTPException(status_code=404, detail="Conversation not found")
    cleaned = payload.title.strip()
    if not cleaned:
        raise HTTPException(status_code=400, detail="Title cannot be empty.")
    conv.title = cleaned[:120]
    conv.updated_at = utc_now()
    db.commit()
    return {"conversation_id": conv.id, "title": conv.title}


@router.get("/conversations/{conversation_id}/export")
def export_conversation_markdown(
    conversation_id: str,
    redact_pii: bool = Query(default=False),
    db: Session = Depends(get_db),
):
    conv = db.query(Conversation).filter_by(id=conversation_id).first()
    if not conv:
        raise HTTPException(status_code=404, detail="Conversation not found")

    messages = (
        db.query(Message)
        .filter_by(conversation_id=conversation_id)
        .order_by(Message.created_at.asc(), Message.id.asc())
        .all()
    )

    lines = [
        f"# Staarken AI Session — {conv.title or 'Untitled'}",
        "",
        f"- **Session ID**: `{conv.id}`",
        f"- **Workspace**: `{conv.workspace_id or DEFAULT_WORKSPACE_ID}`",
        f"- **Last Updated**: {conv.updated_at.isoformat() if conv.updated_at else 'N/A'}",
        f"- **PII Redacted Export**: `{redact_pii}`",
        "",
        "---",
        "",
    ]

    for msg in messages:
        header = "## User" if msg.role == "user" else "## Staarken AI"
        if msg.role == "assistant" and msg.evidence_strength:
            header += f" *(Evidence: {msg.evidence_strength})*"
        lines.append(header)
        lines.append("")
        content = msg.content.strip()
        if redact_pii:
            content, _ = scan_and_redact_pii(content, redact=True)
        lines.append(content)
        lines.append("")

        if msg.role == "assistant" and msg.citations:
            lines.append("### Sources Referenced")
            lines.append("")
            for c in msg.citations:
                score_str = f"{c.score * 100:.1f}%" if (0.0 <= (c.score or 0.0) <= 1.0) else f"{c.score:.4f}"
                std = f" | {c.standard}" if c.standard else ""
                yr = f" ({c.version_year})" if c.version_year else ""
                lines.append(
                    f"- **[{c.source_id}]** `{c.document_name}`{std}{yr} "
                    f"(p. {c.page_number}, Score: {score_str})"
                )
            lines.append("")

        if msg.role == "assistant" and msg.provenance_json:
            try:
                p = json.loads(msg.provenance_json)
                lines.append(
                    f"> Provenance: model=`{p.get('llm_model')}`, mode=`{p.get('retrieval_mode')}`, "
                    f"seal=`{(p.get('seal_sha256') or '')[:24]}...`"
                )
                lines.append("")
            except Exception:
                pass

        lines.append("---")
        lines.append("")

    safe_slug = "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in (conv.title or "chat"))[:40]
    filename = f"staarken-{safe_slug or 'chat'}.md"
    return PlainTextResponse(
        content="\n".join(lines),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.delete("/conversations/{conversation_id}")
def delete_conversation(conversation_id: str, db: Session = Depends(get_db)):
    conv = db.query(Conversation).filter_by(id=conversation_id).first()
    if not conv:
        raise HTTPException(status_code=404, detail="Conversation not found")
    db.delete(conv)
    db.commit()
    return {"status": "deleted", "conversation_id": conversation_id}


@router.post("", response_model=ChatResponse)
async def chat_endpoint(request: ChatRequest, db: Session = Depends(get_db)):
    cleaned_query = request.query.strip()
    if not cleaned_query:
        raise HTTPException(status_code=400, detail="Query cannot be empty.")

    ws_id = request.workspace_id or DEFAULT_WORKSPACE_ID
    conv_id = _get_or_create_conversation(db, request.conversation_id, cleaned_query, ws_id)
    history = _load_history(db, conv_id)

    result = await asyncio.to_thread(
        rag_engine.generate_response,
        cleaned_query,
        request.category,
        history,
        request.top_k,
        ws_id,
        request.include_superseded,
        request.model_override,
    )

    conv = db.query(Conversation).filter_by(id=conv_id).first()
    if conv:
        conv.updated_at = utc_now()

    db.add(Message(conversation_id=conv_id, role="user", content=cleaned_query))
    asst_msg = Message(
        conversation_id=conv_id,
        role="assistant",
        content=result["answer"],
        evidence_strength=result["evidence_strength"],
        trace_json=json.dumps(result.get("trace")) if result.get("trace") else None,
        verification_json=json.dumps(result.get("verification")) if result.get("verification") else None,
        provenance_json=json.dumps(result.get("provenance")) if result.get("provenance") else None,
    )
    db.add(asst_msg)
    db.flush()

    for c in result["citations"]:
        db.add(CitationRecord(
            message_id=asst_msg.id,
            source_id=c["source_id"],
            document_name=c["document_name"],
            category=c.get("category"),
            page_number=c["page_number"],
            score=c["score"],
            excerpt=c.get("excerpt"),
            parent_id=c.get("parent_id"),
            standard=c.get("standard"),
            clause_id=c.get("clause_id"),
            version_year=c.get("version_year"),
            document_hash=c.get("document_hash"),
        ))

    db.commit()
    return {
        "conversation_id": conv_id,
        "message_id": asst_msg.id,
        "answer": result["answer"],
        "citations": result["citations"],
        "evidence_strength": result["evidence_strength"],
        "retrieval_mode": result.get("retrieval_mode"),
        "rewritten_query": result.get("rewritten_query"),
        "verification": result.get("verification"),
        "provenance": result.get("provenance"),
        "trace": result.get("trace"),
    }


@router.post("/stream")
async def chat_stream_endpoint(request: ChatRequest, db: Session = Depends(get_db)):
    cleaned_query = request.query.strip()
    if not cleaned_query:
        raise HTTPException(status_code=400, detail="Query cannot be empty.")

    ws_id = request.workspace_id or DEFAULT_WORKSPACE_ID
    conv_id = _get_or_create_conversation(db, request.conversation_id, cleaned_query, ws_id)
    history = _load_history(db, conv_id)

    conv = db.query(Conversation).filter_by(id=conv_id).first()
    if conv:
        conv.updated_at = utc_now()
    db.add(Message(conversation_id=conv_id, role="user", content=cleaned_query))
    db.commit()

    async def event_generator() -> AsyncGenerator[str, None]:
        yield f"data: {json.dumps({'type': 'session', 'conversation_id': conv_id})}\n\n"

        accumulated_answer: List[str] = []
        collected_citations: List[dict] = []
        evidence_strength = "No Evidence"
        latest_trace = None
        latest_verification = None
        latest_provenance = None

        async for sse_event in rag_engine.stream_rag_response(
            query=cleaned_query,
            category=request.category or "ALL",
            chat_history=history,
            top_k=request.top_k,
            workspace_id=ws_id,
            include_superseded=request.include_superseded,
            model_override=request.model_override,
        ):
            if sse_event.startswith("data: "):
                raw_data = sse_event[6:].strip()
                try:
                    payload = json.loads(raw_data)
                    ev_type = payload.get("type")
                    if ev_type == "token":
                        accumulated_answer.append(payload.get("content", ""))
                    elif ev_type == "citations":
                        collected_citations = payload.get("citations", [])
                    elif ev_type == "meta":
                        evidence_strength = payload.get("evidence_strength", evidence_strength)
                        latest_trace = payload.get("trace")
                    elif ev_type == "audit":
                        latest_verification = payload.get("verification")
                        latest_provenance = payload.get("provenance")
                        if payload.get("trace"):
                            latest_trace = payload.get("trace")
                    elif ev_type == "done":
                        # Persist right before emitting done so UI gets real message_id
                        saved_id = _persist_streamed_message(
                            conv_id=conv_id,
                            full_text="".join(accumulated_answer).strip(),
                            evidence_strength=evidence_strength,
                            collected_citations=collected_citations,
                            trace=latest_trace,
                            verification=latest_verification,
                            provenance=latest_provenance,
                        )
                        if saved_id is not None:
                            yield f"data: {json.dumps({'type': 'saved', 'message_id': saved_id})}\n\n"
                except json.JSONDecodeError:
                    pass
            yield sse_event

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


def _persist_streamed_message(
    *,
    conv_id: str,
    full_text: str,
    evidence_strength: str,
    collected_citations: List[dict],
    trace: Optional[dict],
    verification: Optional[dict],
    provenance: Optional[dict],
) -> Optional[int]:
    if not full_text:
        return None
    stream_db = SessionLocal()
    try:
        c_row = stream_db.query(Conversation).filter_by(id=conv_id).first()
        if c_row:
            c_row.updated_at = utc_now()

        asst_msg = Message(
            conversation_id=conv_id,
            role="assistant",
            content=full_text,
            evidence_strength=evidence_strength,
            trace_json=json.dumps(trace) if trace else None,
            verification_json=json.dumps(verification) if verification else None,
            provenance_json=json.dumps(provenance) if provenance else None,
        )
        stream_db.add(asst_msg)
        stream_db.flush()

        for c in collected_citations:
            stream_db.add(CitationRecord(
                message_id=asst_msg.id,
                source_id=c.get("source_id", "SOURCE"),
                document_name=c.get("document_name", ""),
                category=c.get("category"),
                page_number=c.get("page_number", 1),
                score=c.get("score", 0.0),
                excerpt=c.get("excerpt"),
                parent_id=c.get("parent_id"),
                standard=c.get("standard"),
                clause_id=c.get("clause_id"),
                version_year=c.get("version_year"),
                document_hash=c.get("document_hash"),
            ))
        stream_db.commit()
        return asst_msg.id
    except Exception as e:
        stream_db.rollback()
        print(f"[!] Error saving streamed message: {e}")
        return None
    finally:
        stream_db.close()
