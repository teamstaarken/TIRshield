from datetime import datetime, timezone
from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from backend.app.database.session import Base


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Workspace(Base):
    __tablename__ = "workspaces"

    id = Column(String(64), primary_key=True, index=True)
    name = Column(String(120), nullable=False)
    description = Column(String(300), default="")
    include_baseline = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), default=utc_now)


class DocumentRecord(Base):
    __tablename__ = "documents"

    id = Column(Integer, primary_key=True, index=True)
    filename = Column(String(255), nullable=False)
    relative_path = Column(String(512), nullable=True, index=True)
    file_hash = Column(String(64), unique=True, index=True, nullable=True)
    category = Column(String(50), index=True, default="Other")
    workspace_id = Column(String(64), index=True, default="baseline")
    classification = Column(String(50), default="INTERNAL")
    # Version & standard metadata
    standard = Column(String(80), nullable=True, index=True)
    doc_type = Column(String(40), nullable=True)
    version_year = Column(Integer, nullable=True, index=True)
    lifecycle_status = Column(String(20), default="ACTIVE")  # ACTIVE | SUPERSEDED
    pii_redacted = Column(Integer, default=0)
    checkpoint_page = Column(Integer, default=0)
    # QUEUED | INDEXING | INDEXED | FAILED (legacy rows may hold ACTIVE)
    status = Column(String(20), default="INDEXED")
    chunks_count = Column(Integer, default=0)
    file_size = Column(Integer, default=0)
    error_message = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now)
    updated_at = Column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)


class ParentChunk(Base):
    __tablename__ = "parent_chunks"

    id = Column(String(64), primary_key=True, index=True)
    file_hash = Column(String(64), index=True, nullable=False)
    document_name = Column(String(255), nullable=False)
    category = Column(String(50), index=True, default="Other")
    workspace_id = Column(String(64), index=True, default="baseline")
    page_number = Column(Integer, default=1)
    section = Column(String(255), nullable=True)
    standard = Column(String(80), nullable=True)
    version_year = Column(Integer, nullable=True)
    clause_id = Column(String(80), nullable=True)
    text = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utc_now)


class Conversation(Base):
    __tablename__ = "conversations"

    id = Column(String(36), primary_key=True, index=True)
    title = Column(String(255), default="New Conversation")
    workspace_id = Column(String(64), index=True, default="baseline")
    created_at = Column(DateTime(timezone=True), default=utc_now)
    updated_at = Column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)

    messages = relationship("Message", back_populates="conversation", cascade="all, delete-orphan")


class Message(Base):
    __tablename__ = "messages"

    id = Column(Integer, primary_key=True, index=True)
    conversation_id = Column(String(36), ForeignKey("conversations.id", ondelete="CASCADE"), nullable=False)
    role = Column(String(20), nullable=False)  # "user" or "assistant"
    content = Column(Text, nullable=False)
    evidence_strength = Column(String(50), nullable=True)
    trace_json = Column(Text, nullable=True)
    verification_json = Column(Text, nullable=True)
    provenance_json = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now)

    conversation = relationship("Conversation", back_populates="messages")
    citations = relationship("CitationRecord", back_populates="message", cascade="all, delete-orphan")
    feedbacks = relationship("MessageFeedback", back_populates="message", cascade="all, delete-orphan")


class CitationRecord(Base):
    __tablename__ = "citations"

    id = Column(Integer, primary_key=True, index=True)
    message_id = Column(Integer, ForeignKey("messages.id", ondelete="CASCADE"), nullable=False)
    source_id = Column(String(50))
    document_name = Column(String(255))
    category = Column(String(50), nullable=True)
    page_number = Column(Integer)
    score = Column(Float)
    excerpt = Column(Text, nullable=True)
    parent_id = Column(String(64), nullable=True)
    standard = Column(String(80), nullable=True)
    clause_id = Column(String(80), nullable=True)
    version_year = Column(Integer, nullable=True)
    document_hash = Column(String(64), nullable=True)

    message = relationship("Message", back_populates="citations")


class MessageFeedback(Base):
    __tablename__ = "message_feedback"

    id = Column(Integer, primary_key=True, index=True)
    message_id = Column(Integer, ForeignKey("messages.id", ondelete="CASCADE"), nullable=False)
    rating = Column(Integer, nullable=False)  # 1 (up) or -1 (down)
    reason = Column(String(64), nullable=True)
    comment = Column(Text, nullable=True)
    promoted_to_eval = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), default=utc_now)

    message = relationship("Message", back_populates="feedbacks")


class WorkflowRun(Base):
    __tablename__ = "workflow_runs"

    id = Column(String(36), primary_key=True, index=True)
    workflow_type = Column(String(50), index=True, nullable=False)
    workspace_id = Column(String(64), index=True, default="baseline")
    title = Column(String(255), nullable=False)
    input_summary = Column(Text, nullable=True)
    output_markdown = Column(Text, nullable=False)
    output_json = Column(Text, nullable=True)
    provenance_json = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now)


class EvalCase(Base):
    __tablename__ = "eval_cases"

    id = Column(Integer, primary_key=True, index=True)
    query = Column(Text, nullable=False)
    category = Column(String(50), default="ALL")
    expected_doc_keywords = Column(Text, default="[]")  # JSON list of filename substrings
    expected_terms = Column(Text, default="[]")         # JSON list of clause/answer terms
    expect_abstain = Column(Boolean, default=False)
    source = Column(String(32), default="seed")         # seed | user | feedback
    created_at = Column(DateTime(timezone=True), default=utc_now)


class EvalRun(Base):
    __tablename__ = "eval_runs"

    id = Column(Integer, primary_key=True, index=True)
    total_cases = Column(Integer, default=0)
    recall_at_k = Column(Float, default=0.0)
    mrr = Column(Float, default=0.0)
    ndcg_at_k = Column(Float, default=0.0)
    term_coverage = Column(Float, default=0.0)
    abstention_accuracy = Column(Float, default=0.0)
    avg_latency_ms = Column(Float, default=0.0)
    retrieval_mode = Column(String(64), nullable=True)
    details_json = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now)
