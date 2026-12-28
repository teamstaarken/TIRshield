import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[3]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.app.database.models import CitationRecord, Conversation, DocumentRecord, Message
from backend.app.database.session import SessionLocal, ensure_schema_migrations


def inspect_database():
    ensure_schema_migrations()
    db = SessionLocal()
    try:
        print("\n" + "=" * 75)
        print("STAARKEN AI — DATABASE REGISTRY AUDIT (staarken.db)")
        print("=" * 75)

        docs = db.query(DocumentRecord).order_by(DocumentRecord.id.asc()).all()
        print(f"\n[1] INDEXED DOCUMENTS ({len(docs)} registered):")
        print("-" * 75)
        if not docs:
            print("No documents found in the database.")
        else:
            for d in docs:
                hash_preview = f"{d.file_hash[:16]}..." if d.file_hash else "N/A"
                print(
                    f"• ID: {d.id:<3} | Status: {d.status:<8} | Category: {d.category:<14} | "
                    f"Chunks: {d.chunks_count:<4} | File: {d.filename}"
                )
                print(f"  Path: {d.relative_path or '-'} | SHA-256: {hash_preview} | Added: {d.created_at}")
                if d.error_message:
                    print(f"  Error: {d.error_message}")

        conversations = db.query(Conversation).order_by(Conversation.updated_at.desc()).all()
        print(f"\n[2] CONVERSATIONS & CHAT SESSIONS ({len(conversations)} total):")
        print("-" * 75)
        if not conversations:
            print("No conversations recorded yet.")
        else:
            for conv in conversations:
                print(f"\n► Session ID: {conv.id}")
                print(f"  Title     : {conv.title}")
                print(f"  Updated   : {conv.updated_at}")

                messages = (
                    db.query(Message)
                    .filter_by(conversation_id=conv.id)
                    .order_by(Message.created_at.asc())
                    .all()
                )
                for msg in messages:
                    role_tag = "[USER]" if msg.role == "user" else "[STAARKEN AI]"
                    clean_content = msg.content.strip().replace("\n", " ")
                    preview = clean_content[:120] + ("..." if len(clean_content) > 120 else "")
                    print(f"    {role_tag} (Msg ID: {msg.id}): \"{preview}\"")

                    if msg.role == "assistant":
                        citations = db.query(CitationRecord).filter_by(message_id=msg.id).all()
                        if citations:
                            for c in citations:
                                print(
                                    f"      - [{c.source_id}] {c.document_name} "
                                    f"(p.{c.page_number}) | Score: {c.score:.4f}"
                                )
                        else:
                            print("      - Citations: None")

        print("\n" + "=" * 75 + "\n")
    finally:
        db.close()


if __name__ == "__main__":
    inspect_database()
