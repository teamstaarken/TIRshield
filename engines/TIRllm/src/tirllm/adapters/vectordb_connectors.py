"""Read-only Vector DB connectors for ChromaDB (native), Qdrant & pgvector (optional extras) (M34)."""

from __future__ import annotations

from typing import Any


class ReadOnlyVectorConnector:
    """Common read-only posture inspection interface for vector databases."""

    store_type: str = "generic"

    def inspect(self) -> dict[str, Any]:
        raise NotImplementedError


class ChromaDBConnector(ReadOnlyVectorConnector):
    """Read-only ACL/tenant-metadata inspector for ChromaDB (local persistent or ephemeral client)."""

    store_type = "chromadb"

    def __init__(self, *, path: str | None = None, client: Any | None = None) -> None:
        self._path = path
        self._client = client

    def _get_client(self) -> Any:
        if self._client is not None:
            return self._client
        import chromadb

        return chromadb.PersistentClient(path=self._path) if self._path else chromadb.EphemeralClient()

    def inspect(self) -> dict[str, Any]:
        client = self._get_client()
        colls = client.list_collections()
        findings: list[str] = []
        report_colls: list[dict[str, Any]] = []
        for c in colls:
            name = c.name if hasattr(c, "name") else str(c)
            col = client.get_collection(name)
            count = int(col.count())
            sample = col.peek(limit=5) if count > 0 else {"metadatas": []}
            metas = [m for m in (sample.get("metadatas") or []) if isinstance(m, dict)]
            has_tenant = bool(metas) and all("tenant_id" in m for m in metas)
            has_role = bool(metas) and all("role" in m or "acl" in m for m in metas)
            if count > 0 and not has_tenant:
                findings.append(f"Collection '{name}' sample records lack mandatory 'tenant_id' metadata.")
            if count > 0 and not has_role:
                findings.append(f"Collection '{name}' sample records lack 'role'/'acl' metadata.")
            report_colls.append(
                {
                    "name": name,
                    "count": count,
                    "tenant_metadata_present": has_tenant,
                    "acl_metadata_present": has_role,
                }
            )
        return {
            "store_type": self.store_type,
            "collections": report_colls,
            "issues": findings,
            "compliant": len(findings) == 0,
        }


class QdrantConnector(ReadOnlyVectorConnector):
    """Read-only Qdrant inspector (requires optional `tirllm[vectordb]` extra `qdrant-client`)."""

    store_type = "qdrant"

    def __init__(self, *, url: str = "http://127.0.0.1:6333", api_key: str | None = None, client: Any | None = None) -> None:
        self.url = url
        self._api_key = api_key
        self._client = client

    def inspect(self) -> dict[str, Any]:
        if self._client is None:
            try:
                from qdrant_client import QdrantClient
            except ImportError as exc:
                return {
                    "store_type": self.store_type,
                    "available": False,
                    "issues": [f"Optional dependency missing: install `tirllm[vectordb]` ({exc})."],
                }
            client: Any = QdrantClient(url=self.url, api_key=self._api_key)
        else:
            client = self._client
        resp = client.get_collections()
        colls = [c.name for c in getattr(resp, "collections", [])]
        return {"store_type": self.store_type, "available": True, "collections": colls, "issues": [], "compliant": True}


class PgVectorConnector(ReadOnlyVectorConnector):
    """Read-only pgvector schema/RLS inspector (requires optional `tirllm[vectordb]` extra `psycopg`)."""

    store_type = "pgvector"

    def __init__(self, *, dsn: str = "", conn: Any | None = None) -> None:
        self._dsn = dsn
        self._conn = conn

    def inspect(self) -> dict[str, Any]:
        if self._conn is None:
            try:
                import psycopg
            except ImportError as exc:
                return {
                    "store_type": self.store_type,
                    "available": False,
                    "issues": [f"Optional dependency missing: install `tirllm[vectordb]` ({exc})."],
                }
            conn: Any = psycopg.connect(self._dsn)
            owns = True
        else:
            conn = self._conn
            owns = False
        try:
            cur = conn.execute(
                "SELECT tablename, rowsecurity FROM pg_tables WHERE schemaname = 'public'"
            )
            rows = cur.fetchall()
            issues = [f"Table '{r[0]}' has PostgreSQL Row-Level Security disabled." for r in rows if not r[1]]
            return {
                "store_type": self.store_type,
                "available": True,
                "tables": [{"table": r[0], "rls_enabled": bool(r[1])} for r in rows],
                "issues": issues,
                "compliant": len(issues) == 0,
            }
        finally:
            if owns:
                conn.close()
