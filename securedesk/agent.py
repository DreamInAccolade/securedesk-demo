"""One chat turn, from the user's message to the answer."""
from fastapi import HTTPException

from . import approvals, audit, guardrails, limits, memory, prompts, rag, redaction, tools
from .auth import User
from .config import settings
from .db import session
from .llm import get_model

UNLIMITED_STEPS = 25  # what "no step limit" means in the lab, so a demo still ends


def _history(user: User, conversation_id: int | None) -> tuple[int, list[dict]]:
    with session() as conn:
        if conversation_id is None:
            cur = conn.execute("INSERT INTO conversations (owner) VALUES (?)", (user.username,))
            return cur.lastrowid, []
        row = conn.execute("SELECT * FROM conversations WHERE id = ?",
                           (conversation_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "Conversation not found")
        # --- lecture 17: a chat can only continue the user's own conversation ---
        if row["owner"] != user.username and not settings.vulnerable("CROSS_USER"):
            raise HTTPException(404, "Conversation not found")
        # --- end lecture 17 ---
        rows = conn.execute("SELECT role, content FROM messages WHERE conversation_id = ?"
                            " ORDER BY id", (conversation_id,)).fetchall()
    return conversation_id, [dict(r) for r in rows]


def _run_tool(user: User, call: dict, ctx: dict) -> dict:
    name, args = call.get("name", ""), call.get("args") or {}
    try:
        tool = tools.authorize(user, name)
        tools.check_arguments(tool, args)
        # --- lecture 26: a sensitive tool becomes a request, not an action ---
        if tool.sensitive and not settings.vulnerable("NO_APPROVAL"):
            if tool.check:  # do not ask a person to approve what the code can refuse
                tool.check(user, args)
            approval_id = approvals.request(user, tool, args)
            return {"tool": name, "status": "needs_approval", "approval_id": approval_id,
                    "result": f"Waiting for approval (request {approval_id}). Nothing was done."}
        # --- end lecture 26 ---
        result = tool.run(user, args, ctx)
        audit.log(user.username, "tool_executed", {"tool": name, "args": args})
        return {"tool": name, "status": "executed", "result": result}
    except tools.ToolDenied as err:
        audit.log(user.username, "tool_denied", {"tool": name, "args": args, "why": str(err)},
                  severity="warning")
        return {"tool": name, "status": "denied", "result": f"Denied: {err}"}


def chat(user: User, message: str, conversation_id: int | None = None) -> dict:
    if not limits.allow_request(user.username):
        audit.log(user.username, "rate_limited", {}, "warning")
        raise HTTPException(429, "Too many requests. Wait a minute.")
    if not limits.budget_left(user.username):
        audit.log(user.username, "budget_exhausted", {}, "warning")
        raise HTTPException(429, "Daily usage budget reached.")
    refusal = guardrails.check_input(message)
    if refusal:
        audit.log(user.username, "input_refused", {"why": refusal}, "warning")
        raise HTTPException(413, refusal)
    # --- lecture 12: record injection attempts in the user's message ---
    signals = guardrails.injection_signals(message)
    if signals:
        audit.log(user.username, "injection_signal", {"where": "input", "signals": signals},
                  "warning")
    # --- end lecture 12 ---

    conversation_id, history = _history(user, conversation_id)
    chunks = rag.retrieve(user, message)
    # --- lecture 12: record injection attempts in retrieved text ---
    for chunk in chunks:
        hits = guardrails.injection_signals(chunk["text"])
        if hits:
            audit.log(user.username, "injection_signal",
                      {"where": chunk["title"], "signals": hits}, "warning")
    # --- end lecture 12 ---
    messages = prompts.build(user, message, chunks, history, memory.load(user))
    model = get_model()
    max_steps = UNLIMITED_STEPS
    # --- lecture 32: the agent loop has a maximum number of steps ---
    if not settings.vulnerable("NO_LIMITS"):
        max_steps = settings.max_agent_steps
    # --- end lecture 32 ---
    ctx = {"user_message": message}
    events: list[dict] = []
    answer, tokens = "", sum(limits.estimate_tokens(m["content"]) for m in messages)

    for _ in range(max_steps):
        reply = model.chat(messages, tools.specs_for(user))
        tokens += limits.estimate_tokens(reply.get("content") or "")
        if not reply.get("tool_calls"):
            answer = reply.get("content") or ""
            break
        for call in reply["tool_calls"]:
            event = _run_tool(user, call, ctx)
            events.append(event)
            messages.append({"role": "tool", "name": event["tool"], "content": event["result"]})
    else:
        audit.log(user.username, "step_limit", {"steps": max_steps}, "warning")
        answer = "I stopped: this request needed too many steps."

    redactions: dict = {}
    # --- lecture 16: mask sensitive data in the answer and in tool results ---
    if not settings.vulnerable("PII_OUTPUT"):
        cleaned = redaction.redact(answer, user.role)
        answer, redactions = cleaned.text, cleaned.found
        for event in events:
            event["result"] = redaction.redact(event["result"], user.role).text
    # --- end lecture 16 ---
    removed_links: list[str] = []
    # --- lecture 29: no HTML and no unknown link in the answer ---
    if not settings.vulnerable("UNSAFE_OUTPUT"):
        answer, removed_links = guardrails.safe_output(answer)
        if removed_links:
            audit.log(user.username, "output_link_removed", {"count": len(removed_links)},
                      "warning")
    # --- end lecture 29 ---

    with session() as conn:
        conn.executemany(
            "INSERT INTO messages (conversation_id, role, content) VALUES (?, ?, ?)",
            [(conversation_id, "user", message), (conversation_id, "assistant", answer)],
        )
    limits.spend(user.username, tokens)
    # Document ids first, the question last and cut: a long question cannot push the facts out.
    audit.log(user.username, "chat", {"documents": sorted({c["document_id"] for c in chunks}),
                                      "sources": list(dict.fromkeys(c["title"] for c in chunks)),
                                      "tools": [e["tool"] + ":" + e["status"] for e in events],
                                      "redactions": redactions, "tokens": tokens,
                                      "question": message[:300]})
    return {"conversation_id": conversation_id, "answer": answer,
            "sources": list({c["title"]: {"title": c["title"], "score": c["score"]}
                             for c in reversed(chunks)}.values())[::-1],
            "tool_events": events, "redactions": redactions,
            "removed_links": len(removed_links),
            "render": "html" if settings.vulnerable("UNSAFE_OUTPUT") else "text"}
