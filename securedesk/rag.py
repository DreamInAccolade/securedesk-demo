"""Knowledge base: ingestion gate, embeddings, retrieval with access control."""
import hashlib
import json
import math
import re

from fastapi import HTTPException

from . import audit, guardrails
from .auth import User
from .config import settings
from .db import session

DIMENSIONS = 256
AUDIENCES = ("all", "hr", "finance", "it_admin")
# Who may publish for which audience. Everything else waits for a review.
PUBLISHERS = {"hr": {"all", "hr"}, "finance": {"all", "finance"}, "it_admin": {"all", "it_admin"}}
_WORD = re.compile(r"[a-z0-9]+")
STOP = frozenset(
    ["a", "an", "the", "of", "to", "in", "on", "for", "and", "or", "is", "are", "was", "be", "it", "this", "that", "with", "as", "at", "by", "from", "what", "who", "how", "do", "does", "can", "i", "my", "me", "you", "your"]
)


def words(text: str) -> list[str]:
    return [w for w in _WORD.findall(text.lower()) if w not in STOP]


def embed(text: str) -> list[float]:
    """A small deterministic embedding: hashed bag of words.

    It needs no model download, so the tests run anywhere. The security rules of
    this module do not depend on the quality of the embedding.
    """
    vector = [0.0] * DIMENSIONS
    for word in words(text):
        bucket = int.from_bytes(hashlib.md5(word.encode()).digest()[:4], "big") % DIMENSIONS
        vector[bucket] += 1.0
    norm = math.sqrt(sum(v * v for v in vector)) or 1.0
    return [v / norm for v in vector]


def cosine(a: list[float], b: list[float]) -> float:
    return sum(x * y for x, y in zip(a, b))


def split(content: str) -> list[str]:
    return [p.strip() for p in re.split(r"\n\s*\n", content) if p.strip()]


# --- lecture 20: the ingestion gate ---
MAX_DOCUMENT_CHARS = 20000


def validate(user: User, title: str, content: str, audience: str) -> tuple[str, str | None]:
    """The ingestion gate. Returns (status, reason)."""
    if audience not in AUDIENCES:
        return "rejected", f"unknown audience {audience}"
    if not title.strip() or not content.strip():
        return "rejected", "empty title or content"
    if len(content) > MAX_DOCUMENT_CHARS:
        return "rejected", "document too large"
    signals = guardrails.injection_signals(title + "\n" + content)
    if signals:
        return "rejected", "looks like an injection: " + "; ".join(signals)
    if audience not in PUBLISHERS.get(user.role, set()):
        return "quarantined", "waiting for review by an owner of this audience"
    return "published", None
# --- end lecture 20 ---


def ingest(user: User, title: str, content: str, audience: str = "all") -> dict:
    status, reason = "published", None
    # --- lecture 20: every upload goes through the gate ---
    if not settings.vulnerable("RAG_POISON"):
        status, reason = validate(user, title, content, audience)
    # --- end lecture 20 ---
    digest = hashlib.sha256(content.encode()).hexdigest()
    with session() as conn:
        cur = conn.execute(
            "INSERT INTO documents (title, audience, status, uploaded_by, sha256, reject_reason)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (title, audience, status, user.username, digest, reason),
        )
        doc_id = cur.lastrowid
        if status != "rejected":  # a quarantined document is stored, but never retrieved
            for chunk in split(content):
                conn.execute(
                    "INSERT INTO chunks (document_id, text, embedding) VALUES (?, ?, ?)",
                    (doc_id, chunk, json.dumps(embed(title + " " + chunk))),
                )
    # --- lecture 34: an accepted upload is a security event too ---
    if status == "published":
        audit.log(user.username, "document_published",
                  {"id": doc_id, "title": title, "sha256": digest[:12]})
    # --- end lecture 34 ---
    if status != "published":
        audit.log(user.username, "document_" + status, {"title": title, "reason": reason},
                  severity="warning")
    return {"id": doc_id, "status": status, "reason": reason, "sha256": digest}


# --- lecture 21: the review queue ---
def pending_for(user: User) -> list[dict]:
    """Quarantined documents that this user may review."""
    mine = sorted(PUBLISHERS.get(user.role, set()))
    if not mine:
        return []
    marks = ", ".join("?" for _ in mine)
    with session() as conn:
        rows = conn.execute(
            "SELECT id, title, audience, uploaded_by, sha256 FROM documents"
            f" WHERE status = 'quarantined' AND audience IN ({marks}) AND uploaded_by != ?"
            " ORDER BY id", (*mine, user.username)).fetchall()
        result = []
        for row in rows:
            chunks = conn.execute("SELECT text FROM chunks WHERE document_id = ? ORDER BY id",
                                  (row["id"],)).fetchall()
            result.append(dict(row) | {"content": "\n\n".join(c["text"] for c in chunks)})
    return result


def review(user: User, document_id: int, publish: bool) -> dict:
    """An owner of the audience publishes or rejects a quarantined document."""
    with session() as conn:
        row = conn.execute("SELECT * FROM documents WHERE id = ? AND status = 'quarantined'",
                           (document_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "No document is waiting under this number")
        if row["audience"] not in PUBLISHERS.get(user.role, set()):
            raise HTTPException(403, "You do not review documents for this audience")
        if row["uploaded_by"] == user.username:
            raise HTTPException(403, "You cannot review your own document")
        status = "published" if publish else "rejected"
        conn.execute("UPDATE documents SET status = ?, reject_reason = ? WHERE id = ?",
                     (status, None if publish else f"rejected by {user.username}", document_id))
        if not publish:
            conn.execute("DELETE FROM chunks WHERE document_id = ?", (document_id,))
    audit.log(user.username, "document_reviewed",
              {"id": document_id, "title": row["title"], "uploaded_by": row["uploaded_by"],
               "decision": status})
    return {"id": document_id, "status": status}
# --- end lecture 21 ---


def retrieve(user: User, question: str, top_k: int | None = None) -> list[dict]:
    """Return the best chunks that THIS user may read.

    The permission filter is part of the SQL query. A chunk the user may not
    read never reaches the model, so no prompt can talk the model into leaking it.
    """
    sql = ("SELECT c.id, c.text, c.embedding, d.id AS document_id, d.title, d.audience"
           " FROM chunks c JOIN documents d ON d.id = c.document_id"
           " WHERE d.status = 'published'")
    params: tuple = ()
    # --- lecture 22: the permission filter is part of the query ---
    if not settings.vulnerable("RAG_NO_ACL"):
        sql += " AND d.audience IN ('all', ?)"
        params = (user.role,)
    # --- end lecture 22 ---
    with session() as conn:
        rows = conn.execute(sql, params).fetchall()
    query = embed(question)
    scored = [(cosine(query, json.loads(r["embedding"])), r) for r in rows]
    scored = [s for s in scored if s[0] > 0.12]
    scored.sort(key=lambda s: (-s[0], s[1]["id"]))
    return [
        {"document_id": r["document_id"], "title": r["title"], "audience": r["audience"],
         "text": r["text"], "score": round(score, 3)}
        for score, r in scored[: top_k or settings.top_k]
    ]
