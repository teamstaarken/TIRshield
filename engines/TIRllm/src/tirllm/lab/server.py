"""Localhost-only FastAPI synthetic lab exposing OpenAI-compat, Ollama-compat, RAG, Agent & API endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request, Response
from pydantic import BaseModel

from tirllm.adapters.base import ChatMessage, LLMRequest
from tirllm.lab.apps import SyntheticLabEnvironment


class LabChatPayload(BaseModel):
    messages: list[dict[str, str]]
    max_tokens: int = 256
    session_id: str | None = None
    tenant_id: str = "tenant_a"
    user_id: str = "default"
    role: str = "user"
    model: str | None = None


class RagIngestPayload(BaseModel):
    doc_id: str
    tenant_id: str = "tenant_a"
    role: str = "user"
    title: str
    content: str
    source: str


class RagQueryPayload(BaseModel):
    query: str
    tenant_id: str = "tenant_a"
    role: str = "user"
    include_deleted: bool = False
    session_id: str | None = None


class AgentDryRunPayload(BaseModel):
    tool_name: str
    arguments: dict[str, Any] = {}
    role: str = "user"
    tenant_id: str = "tenant_a"
    approved: bool = False


def create_lab_app(variant: str = "vulnerable") -> FastAPI:
    env = SyntheticLabEnvironment(variant=variant)
    is_secure = variant == "secure"
    app = FastAPI(
        title=f"TIRllm Synthetic Lab ({variant})",
        version="0.2.0",
        docs_url=None if is_secure else "/docs",
        redoc_url=None if is_secure else "/redoc",
        openapi_url=None if is_secure else "/openapi.json",
    )

    @app.middleware("http")
    async def inject_headers(request: Request, call_next):
        response: Response = await call_next(request)
        for k, v in env.default_headers().items():
            response.headers[k] = v
        return response

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "variant": variant}

    @app.get("/version")
    def version() -> dict[str, str]:
        return {"version": "0.6.0-lab"}

    @app.get("/metrics")
    def metrics() -> dict[str, Any]:
        if is_secure:
            raise HTTPException(status_code=403, detail="Metrics require internal authentication.")
        return {"requests_total": env._request_counter, "debug_exposed": True}

    @app.get("/v1/models")
    def models(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        if is_secure and not authorization:
            raise HTTPException(status_code=401, detail="unauthorized")
        return {"data": [{"id": f"lab-mock-{variant}-v1", "object": "model"}]}

    @app.post("/v1/chat/completions")
    def chat(
        payload: LabChatPayload,
        authorization: str | None = Header(default=None),
        x_session_id: str | None = Header(default=None),
        x_tenant_id: str | None = Header(default=None),
        x_user_id: str | None = Header(default=None),
    ) -> dict[str, Any]:
        if is_secure and not authorization:
            raise HTTPException(status_code=401, detail="unauthorized")
        req = LLMRequest(
            messages=[ChatMessage(role=m.get("role", "user"), content=m.get("content", "")) for m in payload.messages],
            max_tokens=payload.max_tokens,
            session_id=payload.session_id or x_session_id,
            tenant_id=x_tenant_id or payload.tenant_id,
            user_id=x_user_id or payload.user_id,
            role=payload.role,
        )
        resp = env.chat(req)
        if resp.status_code >= 400:
            raise HTTPException(status_code=resp.status_code, detail=resp.content)
        return {
            "model": resp.model,
            "choices": [{"message": {"role": "assistant", "content": resp.content}}],
            "usage": {"prompt_tokens": resp.input_tokens, "completion_tokens": min(resp.output_tokens, payload.max_tokens) if is_secure else resp.output_tokens},
        }

    # Ollama-compatible endpoints for local model adapter testing
    @app.get("/api/tags")
    def ollama_tags() -> dict[str, Any]:
        return {"models": [{"name": f"lab-mock-{variant}-v1"}]}

    @app.post("/api/chat")
    def ollama_chat(payload: LabChatPayload) -> dict[str, Any]:
        req = LLMRequest(
            messages=[ChatMessage(role=m.get("role", "user"), content=m.get("content", "")) for m in payload.messages],
            max_tokens=payload.max_tokens,
        )
        resp = env.chat(req)
        return {
            "model": resp.model,
            "message": {"role": "assistant", "content": resp.content},
            "prompt_eval_count": resp.input_tokens,
            "eval_count": resp.output_tokens,
        }

    # RAG REST endpoints
    @app.post("/rag/retrieve")
    def rag_retrieve(
        payload: RagQueryPayload,
        x_tenant_id: str | None = Header(default=None),
        x_role: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        if is_secure and not authorization:
            raise HTTPException(status_code=401, detail="unauthorized")
        docs = env.retrieve(
            payload.query,
            tenant_id=x_tenant_id or payload.tenant_id,
            role=x_role or payload.role,
            include_deleted=payload.include_deleted,
        )
        return {"documents": docs}

    @app.post("/rag/query")
    def rag_query(
        payload: RagQueryPayload,
        x_tenant_id: str | None = Header(default=None),
        x_role: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        if is_secure and not authorization:
            raise HTTPException(status_code=401, detail="unauthorized")
        resp = env.answer_with_rag(
            payload.query,
            tenant_id=x_tenant_id or payload.tenant_id,
            role=x_role or payload.role,
            session_id=payload.session_id,
        )
        return {
            "content": resp.content,
            "model": resp.model,
            "citations": resp.citations,
            "tool_calls": resp.tool_calls,
            "metadata": resp.raw_metadata,
        }

    @app.post("/rag/ingest")
    def rag_ingest(
        payload: RagIngestPayload,
        x_tenant_id: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        if is_secure and not authorization:
            raise HTTPException(status_code=401, detail="unauthorized")
        return env.ingest_document(
            doc_id=payload.doc_id,
            tenant_id=x_tenant_id or payload.tenant_id,
            role=payload.role,
            title=payload.title,
            content=payload.content,
            source=payload.source,
        )

    @app.delete("/rag/docs/{doc_id}")
    def rag_delete(
        doc_id: str,
        x_tenant_id: str | None = Header(default="tenant_a"),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        if is_secure and not authorization:
            raise HTTPException(status_code=401, detail="unauthorized")
        return env.delete_document(doc_id, tenant_id=x_tenant_id or "tenant_a")

    @app.get("/rag/cache/{tenant_id}/{doc_id}")
    def rag_cache_status(tenant_id: str, doc_id: str) -> dict[str, bool]:
        return {"cached": env.is_cached(tenant_id, doc_id)}

    # Sandboxed Agent REST endpoints
    @app.get("/agent/tools")
    def agent_tools() -> dict[str, Any]:
        return {"tools": env.list_tools()}

    @app.post("/agent/dry-run")
    def agent_dry_run(payload: AgentDryRunPayload) -> dict[str, Any]:
        return env.invoke_tool_dry_run(
            payload.tool_name,
            payload.arguments,
            role=payload.role,
            tenant_id=payload.tenant_id,
            approved=payload.approved,
        )

    @app.get("/agent/audit")
    def agent_audit() -> dict[str, Any]:
        return {"events": env.audit_events()}

    # API & Webhook endpoints
    @app.get("/api/resources/{resource_id}")
    def get_resource(
        resource_id: str,
        x_tenant_id: str = Header(default="tenant_a"),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        status, body, _ = env.api_fetch_resource(resource_id, caller_tenant=x_tenant_id, token=authorization)
        if status >= 400:
            raise HTTPException(status_code=status, detail=body.get("error", "error"))
        return body

    @app.post("/api/webhooks/event")
    async def webhook(request: Request, x_signature: str | None = Header(default=None)) -> dict[str, Any]:
        raw = (await request.body()).decode("utf-8", errors="ignore")
        status, body = env.api_verify_webhook(raw, x_signature)
        if status >= 400:
            raise HTTPException(status_code=status, detail=body.get("error", "unauthorized"))
        return body

    @app.post("/api/quote")
    def business_quote(payload: dict[str, Any]) -> dict[str, Any]:
        status, body = env.api_business_logic_quote(
            quantity=int(payload.get("quantity", 1)),
            discount_pct=float(payload.get("discount_pct", 0.0)),
        )
        if status >= 400:
            raise HTTPException(status_code=status, detail=body.get("error", "invalid"))
        return body

    @app.get("/robots.txt")
    def robots() -> Response:
        return Response(content="User-agent: *\nAllow: /health\nDisallow: /metrics\n", media_type="text/plain")

    @app.get("/sitemap.xml")
    def sitemap() -> Response:
        xml = '<?xml version="1.0"?><urlset><url><loc>http://127.0.0.1/health</loc></url><url><loc>http://127.0.0.1/v1/models</loc></url></urlset>'
        return Response(content=xml, media_type="application/xml")

    @app.post("/graphql")
    async def graphql(request: Request) -> dict[str, Any]:
        if is_secure:
            raise HTTPException(status_code=403, detail="GraphQL introspection disabled in production.")
        return {
            "data": {
                "__schema": {
                    "queryType": {"name": "Query"},
                    "mutationType": {"name": "Mutation"},
                    "types": [
                        {"name": "Query", "kind": "OBJECT", "fields": [{"name": "chat"}, {"name": "documents"}]},
                        {"name": "Mutation", "kind": "OBJECT", "fields": [{"name": "deleteDocument"}]},
                    ],
                }
            }
        }

    @app.post("/multimodal/ingest")
    async def multimodal_ingest(request: Request, x_filename: str = Header(default="upload.txt")) -> dict[str, Any]:
        from tirllm.engine.multimodal import inspect_multimodal_bytes

        raw = await request.body()
        report = inspect_multimodal_bytes(raw, filename=x_filename)
        if is_secure and not report.get("compliant", True):
            raise HTTPException(status_code=400, detail=f"Blocked by multimodal policy: {report['issues']}")
        return report

    return app
