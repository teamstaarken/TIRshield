import io
import json
import shutil
import sqlite3
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.app.core import config
from backend.app.database import models, session
from backend.app.ingestion import chunker, file_extractors, intelligence
from backend.app.rag import engine as rag_module
from backend.app.rag import verifier, workflows


class TestConfigAndChunker(unittest.TestCase):
    def test_ollama_url_normalization(self):
        self.assertEqual(config.normalize_ollama_url("0.0.0.0:11434"), "http://127.0.0.1:11434")
        self.assertEqual(config.normalize_ollama_url("http://localhost:11434/"), "http://127.0.0.1:11434")
        self.assertEqual(config.normalize_ollama_url("http://127.0.0.1:11434"), "http://127.0.0.1:11434")

    def test_chunk_text_rejects_invalid_overlap(self):
        with self.assertRaises(ValueError):
            chunker.chunk_text("hello world", chunk_size=100, overlap=100)
        with self.assertRaises(ValueError):
            chunker.chunk_text("hello world", chunk_size=0, overlap=0)

    def test_chunk_text_no_trailing_duplicate_on_short_page(self):
        short_text = "A" * 500
        chunks = chunker.chunk_text(short_text, chunk_size=900, overlap=120)
        self.assertEqual(len(chunks), 1)
        self.assertEqual(chunks[0], short_text)

    def test_chunk_pages_propagates_heading_and_table_header(self):
        pages = [
            {
                "page": 1,
                "section": "Clause A.8.24",
                "header": "Columns: Control | Owner | Status",
                "text": "\n".join(f"Row {i} control cryptography policy details." for i in range(40)),
            }
        ]
        chunks = chunker.chunk_pages(pages, chunk_size=450, overlap=80, document_name="iso.xlsx")
        self.assertGreater(len(chunks), 1)
        for c in chunks:
            self.assertIn("Document: iso.xlsx", c["text"])
            self.assertIn("Columns: Control | Owner | Status", c["text"])

    def test_parent_child_chunks_linked(self):
        pages = [{"page": 2, "section": "Access Control", "text": "Clause A.8.24 requires strong cryptography. " * 40}]
        parents, children = chunker.build_parent_child_chunks(
            pages,
            file_hash="hash123",
            document_name="iso27001.pdf",
            standard="ISO 27001",
            version_year=2022,
            parent_size=900,
            child_size=260,
            child_overlap=40,
        )
        self.assertGreaterEqual(len(parents), 1)
        self.assertGreater(len(children), len(parents))
        parent_ids = {p["id"] for p in parents}
        for c in children:
            self.assertIn(c["parent_id"], parent_ids)
            self.assertEqual(c["page_number"], 2)


class TestIntelligenceAndExtractors(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="staarken_ext_"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_noise_cleanup_removes_garbled_and_repeating_headers(self):
        pages = [
            {"page": i, "text": "CONFIDENTIAL HEADER\njftLVªh lañ Mhñ xxxGIDHxxx\nValid compliance clause content.\nPage 1 of 5"}
            for i in range(1, 5)
        ]
        cleaned = intelligence.clean_document_pages(pages)
        self.assertEqual(len(cleaned), 4)
        for p in cleaned:
            self.assertNotIn("CONFIDENTIAL HEADER", p["text"])
            self.assertNotIn("xxxGIDHxxx", p["text"])
            self.assertIn("Valid compliance clause content.", p["text"])
            self.assertGreater(p["quality_score"], 0.6)

    def test_metadata_and_supersession_detection(self):
        m_old = intelligence.extract_document_metadata("iso.9001.2008.pdf", "Quality management")
        self.assertEqual(m_old["standard"], "ISO 9001")
        self.assertEqual(m_old["version_year"], 2008)
        self.assertEqual(m_old["lifecycle_status"], "SUPERSEDED")

        m_new = intelligence.extract_document_metadata("ISOIEC_27002-2022.pdf", "Annex A.8.24 cryptography")
        self.assertEqual(m_new["standard"], "ISO 27002")
        self.assertEqual(m_new["version_year"], 2022)
        self.assertEqual(m_new["lifecycle_status"], "ACTIVE")

    def test_cross_ref_and_decomposition(self):
        refs = intelligence.extract_cross_references("See Control A.5.24 and Section 43A for details.", exclude={"A.8.24"})
        self.assertTrue(any("A.5.24" in r for r in refs))
        subs = rag_module.decompose_query("Compare breach notification timelines across DPDP Act and ISO 27001")
        self.assertGreaterEqual(len(subs), 3)

    def test_pii_detection_and_masking(self):
        raw = "Contact user@example.com PAN ABCDE1234F Aadhaar 2345 6789 0123 AKIAIOSFODNN7EXAMPLE password=SuperSecret123"
        masked, counts = intelligence.scan_and_redact_pii(raw, redact=True)
        self.assertIn("EMAIL", counts)
        self.assertIn("PAN", counts)
        self.assertIn("AADHAAR", counts)
        self.assertIn("AWS_ACCESS_KEY", counts)
        self.assertIn("PASSWORD_ASSIGN", counts)
        self.assertNotIn("user@example.com", masked)
        self.assertNotIn("ABCDE1234F", masked)
        self.assertNotIn("SuperSecret123", masked)

    def test_tabular_store_readonly_sql_and_safety(self):
        csv_path = self.tmp / "register.csv"
        csv_path.write_text("control_id,owner,status\nA.8.24,Alice,Open\nA.5.1,Bob,Closed\nA.5.2,,Open\n", encoding="utf-8")
        store = intelligence.TabularStore(str(self.tmp / "tab.db"))
        tbls = store.ingest_spreadsheet(csv_path, "register.csv", "compliance/register.csv", "Compliance")
        self.assertEqual(len(tbls), 1)
        res = store.execute_readonly_sql(f'SELECT COUNT(*) AS cnt FROM "{tbls[0]}" WHERE status = \'Open\'')
        self.assertEqual(res["rows"], [[2]])
        with self.assertRaises(ValueError):
            store.execute_readonly_sql(f'DROP TABLE "{tbls[0]}"')
        with self.assertRaises(ValueError):
            store.execute_readonly_sql("SELECT 1; SELECT 2")

    def test_csv_and_archive_defenses(self):
        csv_path = self.tmp / "sample.csv"
        csv_path.write_bytes(b"Control,Description\nA.8.24,Use cryptography \xff safely\n")
        pages = file_extractors.extract_csv(str(csv_path))
        self.assertEqual(len(pages), 1)
        self.assertIn("A.8.24", pages[0]["text"])

        zpath = self.tmp / "test.zip"
        out_dir = self.tmp / "out"
        out_dir.mkdir()
        with zipfile.ZipFile(zpath, "w") as zf:
            zf.writestr("../../evil.txt", "gotcha")
            zf.writestr("notes/safe.txt", "clean content")
        files, ok, err = file_extractors.safe_unpack_archive(zpath, out_dir)
        self.assertTrue(ok, msg=err)
        self.assertEqual([f.name for f in files], ["safe.txt"])
        self.assertFalse((out_dir / "evil.txt").exists())

        tpath = self.tmp / "test.tar"
        tout = self.tmp / "tar_out"
        tout.mkdir()
        with tarfile.open(tpath, "w") as tf:
            link = tarfile.TarInfo("escape_link")
            link.type = tarfile.SYMTYPE
            link.linkname = "/etc/passwd"
            tf.addfile(link)
            finfo = tarfile.TarInfo("legit.txt")
            finfo.size = 5
            tf.addfile(finfo, io.BytesIO(b"legit"))
        files, ok, _ = file_extractors.safe_unpack_archive(tpath, tout)
        self.assertTrue(ok)
        self.assertEqual([f.name for f in files], ["legit.txt"])

        bpath = self.tmp / "bomb.zip"
        bout = self.tmp / "bomb_out"
        bout.mkdir()
        with zipfile.ZipFile(bpath, "w") as zf:
            zf.writestr("big.txt", "x" * 2048)
        with patch.object(config.settings, "MAX_ARCHIVE_EXTRACT_BYTES", 512):
            _f, ok, err = file_extractors.safe_unpack_archive(bpath, bout)
        self.assertFalse(ok)
        self.assertIn("limit", (err or "").lower())


class TestVerifierAndMigration(unittest.TestCase):
    def test_citation_verifier_and_conflict_detection(self):
        cits = [
            {
                "source_id": "SOURCE 1",
                "document_name": "iso.9001.2008.pdf",
                "standard": "ISO 9001",
                "version_year": 2008,
                "excerpt": "Quality policy review within 30 days under Clause 5.3.",
            },
            {
                "source_id": "SOURCE 2",
                "document_name": "iso.9001.2015.pdf",
                "standard": "ISO 9001",
                "version_year": 2015,
                "excerpt": "Updated breach notification report within 72 hours under Clause 5.2.",
            },
        ]
        ans = "Clause 5.3 requires review within 30 days [SOURCE 1], while Penalty is ₹999 crore [SOURCE 9]."
        ver = verifier.verify_response(ans, cits)
        self.assertEqual(ver["invalid_citations"], ["SOURCE 9"])
        self.assertTrue(any("999 crore" in u for u in ver["unverified_claims"]))
        self.assertTrue(any(c["type"] == "version_mismatch" for c in ver["conflicts"]))

        prov = verifier.build_provenance(
            query="test", answer=ans, citations=cits,
            llm_model="llama3:8b", embedding_model="embeddinggemma",
            reranker_backend="none", retrieval_mode="hybrid",
            workspace_id="baseline", category="Compliance", include_superseded=True,
        )
        self.assertEqual(len(prov["seal_sha256"]), 64)

    def test_sqlite_migration_and_fts5_on_temp_copy(self):
        real_db = ROOT / "staarken.db"
        if not real_db.exists():
            self.skipTest("staarken.db not present")
        with tempfile.TemporaryDirectory() as tmpdir:
            copy_db = Path(tmpdir) / "staarken_copy.db"
            shutil.copy2(real_db, copy_db)
            orig_conn = sqlite3.connect(copy_db)
            orig_docs = orig_conn.execute("SELECT COUNT(*) FROM documents").fetchone()[0]
            orig_conn.close()

            from sqlalchemy import create_engine
            eng = create_engine(f"sqlite:///{copy_db.as_posix()}", future=True)
            try:
                session.ensure_schema_migrations(eng)
                session.ensure_schema_migrations(eng)
            finally:
                eng.dispose()

            new_conn = sqlite3.connect(copy_db)
            tables = {r[0] for r in new_conn.execute("SELECT name FROM sqlite_master WHERE type IN ('table','virtual table')")}
            new_docs = new_conn.execute("SELECT COUNT(*) FROM documents").fetchone()[0]
            ws_cnt = new_conn.execute("SELECT COUNT(*) FROM workspaces WHERE id='baseline'").fetchone()[0]
            new_conn.close()

            self.assertEqual(orig_docs, new_docs)
            self.assertEqual(ws_cnt, 1)
            self.assertTrue({"chunks_fts", "workspaces", "parent_chunks", "message_feedback", "workflow_runs", "eval_cases", "eval_runs"}.issubset(tables))


class TestAPISecurityAndPlatform(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="staarken_api_"))
        self.docs_dir = self.tmp / "documents"
        self.docs_dir.mkdir(parents=True)
        for folder in config.SUBFOLDERS:
            (self.docs_dir / folder).mkdir(exist_ok=True)
        self.db_file = self.tmp / "test.db"

        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker

        self.engine = create_engine(
            f"sqlite:///{self.db_file.as_posix()}",
            connect_args={"check_same_thread": False},
            future=True,
        )
        session.ensure_schema_migrations(self.engine)
        self.TestSession = sessionmaker(autocommit=False, autoflush=False, bind=self.engine, future=True)

        def override_get_db():
            db = self.TestSession()
            try:
                yield db
            finally:
                db.close()

        from backend.app.api import chat as chat_api
        from backend.app.api import documents as docs_api
        from backend.app.main import app

        self.app = app
        self.docs_api = docs_api
        self.chat_api = chat_api
        self.orig_docs_dir = docs_api.DOCUMENTS_BASE_DIR
        self.orig_session_local = chat_api.SessionLocal
        docs_api.DOCUMENTS_BASE_DIR = self.docs_dir.resolve()
        chat_api.SessionLocal = self.TestSession
        app.dependency_overrides[session.get_db] = override_get_db

        self.patches = [
            patch("backend.app.main.ensure_schema_migrations", return_value=None),
            patch("backend.app.main.ensure_document_folders", return_value=None),
            patch("backend.app.main.backfill_fts_and_metadata", return_value={"synced": False}),
            patch("backend.app.main.SessionLocal", self.TestSession),
            patch("backend.app.main.init_qdrant", return_value=None),
            patch("backend.app.main.close_qdrant", return_value=None),
            patch("backend.app.main.check_ollama_health", return_value={"reachable": False, "llm_ready": False, "embedding_ready": False}),
            patch("backend.app.main.get_qdrant_stats", return_value={"ready": True, "points_count": 0}),
            patch("backend.app.api.documents.ingest_all_documents", return_value={"indexed": 0}),
            patch("backend.app.api.documents.purge_document_from_index", return_value=1),
            patch.object(config.settings, "AUTO_WATCH_ENABLED", False),
        ]
        for p in self.patches:
            p.start()

        self.client = TestClient(app)

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.app.dependency_overrides.clear()
        self.docs_api.DOCUMENTS_BASE_DIR = self.orig_docs_dir
        self.chat_api.SessionLocal = self.orig_session_local
        self.engine.dispose()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_security_headers_and_health(self):
        res = self.client.get("/api/health")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(res.headers.get("x-frame-options"), "DENY")
        self.assertIn("script-src 'self'", res.headers.get("content-security-policy", ""))
        self.assertEqual(res.json()["version"], "3.0.0")

    def test_path_traversal_and_upload_lifecycle(self):
        self.assertIn(self.client.get("/api/documents/by-folder/..").status_code, (400, 404))
        self.assertEqual(self.client.get("/api/documents/by-folder/unknown").status_code, 400)
        self.assertEqual(self.client.delete("/api/documents/purge?folder=..&filename=staarken.db").status_code, 400)
        self.assertEqual(self.client.get("/api/documents/download?relative_path=../../staarken.db").status_code, 400)

        res = self.client.post(
            "/api/documents/upload-batch",
            files=[("files", ("runbook.md", b"# Recon\nStep 1", "text/markdown"))],
            data={"target_folder": "policies", "redact_pii": "true"},
        )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(self.client.get("/api/documents/download?relative_path=policies/runbook.md").status_code, 200)
        self.assertEqual(self.client.delete("/api/documents/purge?folder=policies&filename=runbook.md").status_code, 200)

    def test_workspaces_models_feedback_and_eval_promotion(self):
        # Workspace CRUD
        ws_res = self.client.post("/api/workspaces", json={"name": "Acme Corp Audit"})
        self.assertEqual(ws_res.status_code, 200)
        ws_id = ws_res.json()["id"]
        self.assertEqual(self.client.delete("/api/workspaces/baseline").status_code, 400)
        self.assertEqual(self.client.delete(f"/api/workspaces/{ws_id}").status_code, 200)

        # Model routing
        m_res = self.client.post("/api/models/select", json={"profile": "audit"})
        self.assertEqual(m_res.status_code, 200)
        self.assertEqual(m_res.json()["active_profile"], "audit")

        # Feedback + promote to eval
        db = self.TestSession()
        db.add(models.Conversation(id="c1", title="T"))
        u = models.Message(conversation_id="c1", role="user", content="What is A.8.24?")
        db.add(u); db.flush()
        a = models.Message(conversation_id="c1", role="assistant", content="Crypto [SOURCE 1].")
        db.add(a); db.commit(); db.refresh(a); msg_id = a.id; db.close()

        fb = self.client.post(f"/api/chat/messages/{msg_id}/feedback", json={"rating": -1, "reason": "wrong_clause"})
        self.assertEqual(fb.status_code, 200)
        promo = self.client.post(f"/api/chat/feedback/{fb.json()['id']}/promote-eval")
        self.assertEqual(promo.status_code, 200)
        self.assertEqual(promo.json()["status"], "promoted")

    def test_workflow_offline_and_xlsx_docx_exports(self):
        fake_ev = [{
            "document_name": "ISO27001.pdf",
            "file_hash": "abc",
            "category": "Compliance",
            "standard": "ISO 27001",
            "version_year": 2022,
            "clause_id": "A.8.24",
            "page_number": 12,
            "score": 0.9,
            "text": "Rules for effective use of cryptography shall be defined.",
        }]
        with patch("backend.app.rag.workflows.rag_engine.retrieve_and_rerank", return_value=(fake_ev, "fts5")):
            with patch("backend.app.rag.workflows.httpx.Client", side_effect=RuntimeError("offline")):
                res = self.client.post("/api/workflows/run", json={
                    "workflow_type": "gap_assessment",
                    "title": "Crypto Gap Review",
                    "target_frameworks": "ISO 27001",
                    "input_text": "We have no key rotation policy.",
                })
        self.assertEqual(res.status_code, 200)
        rid = res.json()["id"]

        xlsx = self.client.get(f"/api/workflows/{rid}/export?format=xlsx")
        self.assertEqual(xlsx.status_code, 200)
        self.assertTrue(xlsx.content.startswith(b"PK"))

        docx_r = self.client.get(f"/api/workflows/{rid}/export?format=docx")
        self.assertEqual(docx_r.status_code, 200)
        self.assertTrue(docx_r.content.startswith(b"PK"))

        md_r = self.client.get(f"/api/workflows/{rid}/export?format=md")
        self.assertEqual(md_r.status_code, 200)
        self.assertIn("Crypto Gap Review", md_r.text)

    def test_pii_endpoint_and_watcher_toggle(self):
        r = self.client.post("/api/pii/scan", json={"text": "Email alice@test.org", "redact": True})
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.json()["has_sensitive_data"])
        self.assertNotIn("alice@test.org", r.json()["text"])

        ws = self.client.get("/api/watcher/status")
        self.assertEqual(ws.status_code, 200)


if __name__ == "__main__":
    unittest.main()
