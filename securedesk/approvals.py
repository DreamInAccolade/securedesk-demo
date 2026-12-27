"""Human approval for sensitive actions (ASI09).

The agent never runs a sensitive tool. It files a request. A person with the
right role, who is not the requester, approves or rejects it. The stored
arguments are the ones that run: the model cannot change them afterwards.
"""
# --- lecture 26: approval requests ---
import json

from fastapi import HTTPException

from . import audit, tools
from .auth import User, get_user
from .db import session


def summarize(tool: tools.Tool, args: dict, user: User) -> str:
    shown = {k: user.username if v == "me" else v for k, v in args.items()}
    pairs = ", ".join(f"{k}={v}" for k, v in sorted(shown.items()))
    return f"{user.full_name} ({user.role}) asks to run {tool.name}: {pairs}"


def request(user: User, tool: tools.Tool, args: dict) -> int:
    with session() as conn:
        cur = conn.execute(
            "INSERT INTO approvals (requested_by, tool, args, summary, status)"
            " VALUES (?, ?, ?, ?, 'pending')",
            (user.username, tool.name, json.dumps(args), summarize(tool, args, user)),
        )
    audit.log(user.username, "approval_requested", {"id": cur.lastrowid, "tool": tool.name})
    return cur.lastrowid


def pending_for(approver: User) -> list[dict]:
    with session() as conn:
        rows = conn.execute("SELECT * FROM approvals WHERE status = 'pending'").fetchall()
    return [dict(r) for r in rows
            if tools.REGISTRY[r["tool"]].approver_role == approver.role
            and r["requested_by"] != approver.username]


def decide(approver: User, approval_id: int, approve: bool) -> dict:
    with session() as conn:
        row = conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "No such request")
    tool = tools.REGISTRY[row["tool"]]
    if tool.approver_role != approver.role:
        raise HTTPException(403, "Your role cannot decide this request")
    if row["requested_by"] == approver.username:
        raise HTTPException(403, "You cannot approve your own request")
    # Claim the request in one statement. Two decisions sent at the same moment
    # cannot both find it pending, so the tool cannot run twice.
    with session() as conn:
        claimed = conn.execute("UPDATE approvals SET status = 'deciding'"
                               " WHERE id = ? AND status = 'pending'", (approval_id,)).rowcount
    if not claimed:
        raise HTTPException(409, "This request is already decided")
    result = None
    status = "rejected"
    if approve:
        requester = get_user(row["requested_by"])
        try:
            # TODO lecture 36: an approval cannot run a tool that is switched off
            result = tool.run(requester, json.loads(row["args"]), {})
            status = "approved"
        except tools.ToolDenied as err:
            result, status = str(err), "failed"
    with session() as conn:
        conn.execute("UPDATE approvals SET status = ?, decided_by = ?, result = ? WHERE id = ?",
                     (status, approver.username, result, approval_id))
    audit.log(approver.username, "approval_" + status, {"id": approval_id, "tool": tool.name})
    return {"id": approval_id, "status": status, "result": result}
# --- end lecture 26 ---
