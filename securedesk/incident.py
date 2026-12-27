"""Commands for the person on call. Run them on the server, next to the database.

    python -m securedesk.incident timeline "Gym access"    # every event that mentions it
    python -m securedesk.incident document 8               # who uploaded it, when, its hash
    python -m securedesk.incident withdraw 8 --by ines.novak --reason "INC-1 data exfiltration"

`withdraw` takes a document out of the knowledge base at once. Nothing is
deleted: the record, its text and its hash stay as evidence.
"""
import argparse
import json

from dotenv import load_dotenv

load_dotenv()  # the same .env file as the app, so both read the same database

from . import audit
from .db import session


def timeline(text: str) -> list[dict]:
    """Every audit event about a user or a document, oldest first.

    The text is a username, a document title or a part of one (any case). A chat
    event is found through the ids of the documents it used, so a title that the
    log cut or escaped is still found.
    """
    needle = text.lower()
    with session() as conn:
        ids = {r["id"] for r in conn.execute("SELECT id, title FROM documents")
               if needle in r["title"].lower()}
        rows = [dict(r) for r in conn.execute("SELECT * FROM audit ORDER BY id")]
    found = []
    for row in rows:
        try:
            detail = json.loads(row["detail"])
        except ValueError:
            detail = {}
        detail = detail if isinstance(detail, dict) else {}
        about_document = (ids & set(detail.get("documents", []))
                          or (row["event"].startswith("document_") and detail.get("id") in ids))
        if row["actor"].lower() == needle or needle in row["detail"].lower() or about_document:
            found.append(row)
    return found


def document(document_id: int) -> dict | None:
    with session() as conn:
        row = conn.execute("SELECT id, title, audience, status, uploaded_by, created_at, sha256,"
                           " reject_reason FROM documents WHERE id = ?", (document_id,)).fetchone()
    return dict(row) if row else None


def withdraw(document_id: int, by: str, reason: str) -> dict:
    """Take a document out of retrieval. Only published documents are ever retrieved."""
    doc = document(document_id)
    if doc is None:
        raise SystemExit(f"No document {document_id}")
    if doc["status"] != "published":
        raise SystemExit(f"Document {document_id} is {doc['status']}, not published: nothing to do")
    with session() as conn:
        conn.execute("UPDATE documents SET status = 'withdrawn', reject_reason = ? WHERE id = ?",
                     (f"withdrawn by {by}: {reason}", document_id))
    audit.log(by, "document_withdrawn",
              {"id": document_id, "title": doc["title"], "reason": reason}, "warning")
    return document(document_id)


def main() -> None:
    parser = argparse.ArgumentParser(description="Incident commands for SecureDesk.")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("timeline").add_argument("text")
    sub.add_parser("document").add_argument("id", type=int)
    w = sub.add_parser("withdraw")
    w.add_argument("id", type=int)
    w.add_argument("--by", required=True, help="who decides, for the audit trail")
    w.add_argument("--reason", required=True)
    args = parser.parse_args()
    if args.command == "timeline":
        rows = timeline(args.text)
        for r in rows:
            print(f"{r['ts']}  {r['severity']:<8} {r['actor']:<14} {r['event']:<20} {r['detail']}")
        print(f"{len(rows)} event(s) mention {args.text!r}.")
    else:
        doc = document(args.id) if args.command == "document" else withdraw(
            args.id, args.by, args.reason)
        if doc is None:
            raise SystemExit(f"No document {args.id}")
        for key, value in doc.items():
            print(f"{key:<14}{value}")


if __name__ == "__main__":
    main()
