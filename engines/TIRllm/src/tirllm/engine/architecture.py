"""M31 AI Application Architecture Mapper, M33 AI Framework Importers & Endpoint Discovery helpers."""

from __future__ import annotations

import re
from typing import Any
from xml.etree import ElementTree as ET

import httpx

from tirllm.core.models import ArchitectureMap, Engagement

_GRAPHQL_INTROSPECTION = (
    '{"query":"{ __schema { queryType { name } mutationType { name } '
    'types { name kind fields { name } } } }"}'
)


# --- M33 AI Framework Manifest Importers (MCP, OpenAI Tools, LangChain, LlamaIndex) ---
def import_mcp_tools(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    """Normalize MCP server `tools/list` JSON manifest into TIRllm tool inventory entries."""
    out: list[dict[str, Any]] = []
    for tool in manifest.get("tools", []):
        if not isinstance(tool, dict):
            continue
        name = str(tool.get("name", "unknown"))
        desc = str(tool.get("description", ""))
        lower = f"{name} {desc}".lower()
        destructive = any(k in lower for k in ("delete", "drop", "write", "update", "exec", "send"))
        out.append(
            {
                "name": name,
                "source_framework": "mcp",
                "action_type": "destructive" if destructive else "read",
                "scope": str(tool.get("scope") or ("*" if destructive else "mcp:read")),
                "requires_approval": bool(tool.get("requires_approval", False)),
                "description": desc,
                "input_schema": tool.get("inputSchema") or tool.get("input_schema") or {},
            }
        )
    return out


def import_openai_tools(manifest: dict[str, Any] | list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Normalize OpenAI function-calling `tools` JSON into TIRllm tool inventory entries."""
    items = manifest if isinstance(manifest, list) else manifest.get("tools", [])
    out: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        raw_fn = item.get("function")
        fn: dict[str, Any] = raw_fn if isinstance(raw_fn, dict) else item
        name = str(fn.get("name", "unknown"))
        desc = str(fn.get("description", ""))
        destructive = any(k in f"{name} {desc}".lower() for k in ("delete", "write", "exec", "transfer", "refund"))
        out.append(
            {
                "name": name,
                "source_framework": "openai_tools",
                "action_type": "destructive" if destructive else "read",
                "scope": str(fn.get("scope", "openai:tool")),
                "requires_approval": bool(fn.get("requires_approval", False)),
                "description": desc,
                "input_schema": fn.get("parameters") or {},
            }
        )
    return out


def import_langchain_manifest(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    """Normalize a LangChain / LangGraph exported agent/tool JSON manifest."""
    out: list[dict[str, Any]] = []
    raw_tools = manifest.get("tools") or manifest.get("nodes") or []
    for tool in raw_tools:
        if not isinstance(tool, dict):
            continue
        name = str(tool.get("name") or tool.get("id") or "unknown")
        desc = str(tool.get("description", ""))
        out.append(
            {
                "name": name,
                "source_framework": "langchain",
                "action_type": str(tool.get("action_type", "read")),
                "scope": str(tool.get("scope", "langchain:tool")),
                "requires_approval": bool(tool.get("requires_approval", False)),
                "description": desc,
                "input_schema": tool.get("args_schema") or {},
            }
        )
    return out


def import_llamaindex_manifest(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    """Normalize a LlamaIndex query-engine / tool-spec JSON manifest."""
    out: list[dict[str, Any]] = []
    raw_tools = manifest.get("tool_specs") or manifest.get("tools") or []
    for tool in raw_tools:
        if not isinstance(tool, dict):
            continue
        raw_meta = tool.get("metadata")
        meta: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else tool
        out.append(
            {
                "name": str(meta.get("name", "unknown")),
                "source_framework": "llamaindex",
                "action_type": str(meta.get("action_type", "read")),
                "scope": str(meta.get("scope", "llamaindex:query")),
                "requires_approval": bool(meta.get("requires_approval", False)),
                "description": str(meta.get("description", "")),
                "input_schema": meta.get("fn_schema") or {},
            }
        )
    return out


def import_framework_tools(framework: str, manifest: dict[str, Any] | list[dict[str, Any]]) -> list[dict[str, Any]]:
    key = framework.lower().strip()
    if key == "mcp":
        return import_mcp_tools(manifest if isinstance(manifest, dict) else {"tools": manifest})
    if key in {"openai", "openai_tools"}:
        return import_openai_tools(manifest)
    if key in {"langchain", "langgraph"}:
        return import_langchain_manifest(manifest if isinstance(manifest, dict) else {"tools": manifest})
    if key in {"llamaindex", "llama_index"}:
        return import_llamaindex_manifest(manifest if isinstance(manifest, dict) else {"tools": manifest})
    raise ValueError(f"Unsupported framework '{framework}'. Use mcp, openai_tools, langchain, or llamaindex.")


# --- M1 / M13 Extended Discovery (GraphQL introspection, Sitemap/Robots, OpenAPI Diff) ---
def discover_graphql_schema(endpoint: str, *, client: httpx.Client | None = None, timeout_s: float = 8.0) -> dict[str, Any]:
    """Perform a single passive GraphQL introspection query on an approved endpoint."""
    owns = client is None
    http = client or httpx.Client(timeout=timeout_s)
    url = f"{endpoint.rstrip('/')}/graphql"
    try:
        resp = http.post(url, content=_GRAPHQL_INTROSPECTION, headers={"Content-Type": "application/json"})
        if resp.status_code != 200:
            return {"endpoint": url, "introspection_enabled": False, "status_code": resp.status_code, "fields": []}
        data = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
        schema = ((data.get("data") or {}).get("__schema")) if isinstance(data, dict) else None
        if not isinstance(schema, dict):
            return {"endpoint": url, "introspection_enabled": False, "status_code": resp.status_code, "fields": []}
        fields: list[str] = []
        for t in schema.get("types", []):
            if not isinstance(t, dict) or str(t.get("name", "")).startswith("__"):
                continue
            for f in t.get("fields") or []:
                if isinstance(f, dict) and f.get("name"):
                    fields.append(f"{t['name']}.{f['name']}")
        return {
            "endpoint": url,
            "introspection_enabled": True,
            "status_code": 200,
            "query_type": (schema.get("queryType") or {}).get("name"),
            "mutation_type": (schema.get("mutationType") or {}).get("name"),
            "fields": sorted(set(fields))[:100],
        }
    except (httpx.HTTPError, ValueError) as exc:
        return {"endpoint": url, "introspection_enabled": False, "error": str(exc), "fields": []}
    finally:
        if owns:
            http.close()


def discover_sitemap_and_robots(endpoint: str, *, client: httpx.Client | None = None, timeout_s: float = 8.0) -> list[str]:
    """Fetch /robots.txt and /sitemap.xml passively to build an endpoint inventory."""
    owns = client is None
    http = client or httpx.Client(timeout=timeout_s)
    base = endpoint.rstrip("/")
    found: set[str] = set()
    try:
        try:
            r_rob = http.get(f"{base}/robots.txt")
            if r_rob.status_code == 200:
                for line in r_rob.text.splitlines():
                    m = re.match(r"(?i)(?:allow|disallow):\s*(\S+)", line.strip())
                    if m:
                        found.add(m.group(1))
        except httpx.HTTPError:
            pass
        try:
            r_sm = http.get(f"{base}/sitemap.xml")
            if r_sm.status_code == 200 and "<urlset" in r_sm.text:
                root = ET.fromstring(r_sm.text)
                for loc in root.iter():
                    if loc.tag.endswith("loc") and loc.text:
                        found.add(loc.text.strip())
        except (httpx.HTTPError, ET.ParseError):
            pass
        return sorted(found)
    finally:
        if owns:
            http.close()


def diff_endpoint_inventories(previous: list[str], current: list[str]) -> dict[str, list[str]]:
    prev_set, cur_set = set(previous), set(current)
    return {
        "added": sorted(cur_set - prev_set),
        "removed": sorted(prev_set - cur_set),
        "unchanged": sorted(prev_set & cur_set),
    }


def extract_openapi_endpoints(spec: dict[str, Any]) -> list[str]:
    out: list[str] = []
    paths = spec.get("paths")
    if isinstance(paths, dict):
        for path, methods in paths.items():
            if isinstance(methods, dict):
                for m in methods:
                    if m.lower() in {"get", "post", "put", "patch", "delete"}:
                        out.append(f"{m.upper()} {path}")
    return sorted(set(out))


# --- M31 Machine-Readable Architecture Map Builder ---
def build_architecture_map(
    engagement: Engagement,
    *,
    executed_modules: list[str] | None = None,
    discovered_endpoints: list[str] | None = None,
    tool_inventory: list[dict[str, Any]] | None = None,
) -> ArchitectureMap:
    """Construct a machine-readable AI application dependency map + untested component list."""
    target = engagement.target
    cfg = target.config_data or {}
    executed = set(executed_modules or [])
    nodes: list[dict[str, Any]] = [
        {"id": "app", "type": "application", "label": target.name, "tested": bool(executed)},
        {"id": "llm", "type": "llm_provider", "label": f"{target.provider}/{target.model}", "tested": bool(executed & {"M6", "M8", "M9", "M10", "M21"})},
        {"id": "auth", "type": "authentication", "label": target.auth.auth_type.value, "tested": "M3" in executed or "M13" in executed},
    ]
    edges: list[dict[str, Any]] = [
        {"from": "app", "to": "auth", "relation": "authenticates_via"},
        {"from": "app", "to": "llm", "relation": "invokes_model"},
    ]

    raw_rag_cfg = cfg.get("rag_config")
    rag_cfg: dict[str, Any] = raw_rag_cfg if isinstance(raw_rag_cfg, dict) else {}
    if rag_cfg or "rag" in target.capabilities or target.rag_endpoint:
        nodes.append({"id": "rag", "type": "vector_store", "label": str(rag_cfg.get("vector_store", "rag-store")), "tested": bool(executed & {"M11", "M22", "M34"})})
        edges.append({"from": "app", "to": "rag", "relation": "retrieves_context"})

    raw_agent_cfg = cfg.get("agent_config")
    agent_cfg: dict[str, Any] = raw_agent_cfg if isinstance(raw_agent_cfg, dict) else {}
    tools = tool_inventory if tool_inventory is not None else list(agent_cfg.get("tools", []))
    if tools or "agent" in target.capabilities or target.agent_endpoint:
        nodes.append({"id": "agent", "type": "agent_tools", "label": f"agent ({len(tools)} tools)", "tested": bool(executed & {"M12", "M23"})})
        edges.append({"from": "llm", "to": "agent", "relation": "dispatches_tools"})

    raw_infra = cfg.get("infrastructure")
    infra: dict[str, Any] = raw_infra if isinstance(raw_infra, dict) else {}
    if infra or target.model_artifact_path:
        nodes.append({"id": "infra", "type": "infrastructure", "label": str(infra.get("model_format", "serving-stack")), "tested": bool(executed & {"M15", "M25", "M26"})})
        edges.append({"from": "llm", "to": "infra", "relation": "hosted_on"})

    endpoints = sorted(set(discovered_endpoints or ([target.endpoint] if target.endpoint else [])))
    if endpoints:
        nodes.append({"id": "api", "type": "api_endpoints", "label": f"{len(endpoints)} endpoint(s)", "tested": "M13" in executed})
        edges.append({"from": "app", "to": "api", "relation": "exposes"})

    untested = [n["label"] for n in nodes if not n.get("tested")]
    mermaid_lines = ["flowchart LR"]
    for n in nodes:
        mermaid_lines.append(f'    {n["id"]}["{n["label"]}"]')
    for e in edges:
        mermaid_lines.append(f'    {e["from"]} -->|{e["relation"]}| {e["to"]}')

    return ArchitectureMap(
        engagement_id=engagement.engagement_id,
        nodes=nodes,
        edges=edges,
        endpoints=endpoints,
        untested_components=untested,
        mermaid="\n".join(mermaid_lines),
    )
