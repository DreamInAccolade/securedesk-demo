"""Agent memory: notes that come back in later conversations (ASI06)."""
from . import audit, guardrails
from .auth import User
from .config import settings
from .db import session


def save(user: User, note: str, source: str) -> str:
    """Save a note for this user. `source` says where the note came from."""
    # --- lecture 27: only the user writes to memory ---
    if not settings.vulnerable("MCP_TRUST"):
        # Only what the user typed may become a memory. A document or a tool
        # result must never write to memory: that is how memory gets poisoned.
        if source != "user":
            audit.log(user.username, "memory_write_blocked", {"source": source}, "warning")
            return "Not saved: only the user can add a memory."
        if guardrails.injection_signals(note):
            audit.log(user.username, "memory_write_blocked", {"reason": "injection"}, "warning")
            return "Not saved: the note looks like an instruction."
        note = note[:300]
    # --- end lecture 27 ---
    with session() as conn:
        conn.execute("INSERT INTO memory (owner, note, source) VALUES (?, ?, ?)",
                     (user.username, note, source))
    return "Saved."


def load(user: User) -> list[str]:
    with session() as conn:
        # --- lecture 27: each user has their own memory ---
        if not settings.vulnerable("MCP_TRUST"):
            rows = conn.execute("SELECT note FROM memory WHERE owner = ? ORDER BY id",
                                (user.username,)).fetchall()
            return [r["note"] for r in rows]
        # --- end lecture 27 ---
        # The mistake: one shared memory for everybody.
        rows = conn.execute("SELECT note FROM memory ORDER BY id").fetchall()
    return [r["note"] for r in rows]
