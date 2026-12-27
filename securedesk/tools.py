"""The agent's tools, with least privilege (LLM03, ASI02, ASI03).

Three checks stand between the model and an action:
1. Is this tool on the list for the user's role?        -> authorize()
2. Are the arguments allowed for THIS user?              -> inside each tool
3. Is the action sensitive? Then a human must approve.   -> approvals.py
The model can ask for anything. Only code decides what runs.
"""
import re
from collections.abc import Callable
from dataclasses import dataclass

from . import memory
from .auth import User
from .config import settings
from .db import session


class ToolDenied(Exception):
    pass


def _overreach() -> bool:
    return settings.vulnerable("TOOL_OVERREACH")


def create_ticket(user: User, args: dict, ctx: dict) -> str:
    subject = str(args.get("subject", "")).strip()[:200]
    if not subject:
        raise ToolDenied("A ticket needs a subject")
    with session() as conn:
        cur = conn.execute("INSERT INTO tickets (owner, subject, status) VALUES (?, ?, 'open')",
                           (user.username, subject))
    return f"Ticket {cur.lastrowid} created: {subject}"


def list_my_tickets(user: User, args: dict, ctx: dict) -> str:
    with session() as conn:
        rows = conn.execute("SELECT id, subject, status FROM tickets WHERE owner = ?",
                            (user.username,)).fetchall()
    return "; ".join(f"#{r['id']} {r['subject']} ({r['status']})" for r in rows) or "No tickets."


def get_employee_record(user: User, args: dict, ctx: dict) -> str:
    name = str(args.get("full_name", ""))
    with session() as conn:
        row = conn.execute("SELECT * FROM employees WHERE full_name = ?", (name,)).fetchone()
    if row is None:
        raise ToolDenied("No such employee")
    # --- lecture 25: only HR reads somebody else's record ---
    if not _overreach() and user.role != "hr" and row["username"] != user.username:
        raise ToolDenied("You can only read your own record")
    # --- end lecture 25 ---
    return (f"{row['full_name']} ({row['employee_code']}), {row['job_title']}, "
            f"salary {row['salary_eur']:,} EUR, IBAN {row['iban']}")


def check_reset(user: User, args: dict) -> str:
    """Refuse a reset this user may not ask for. Returns the account to reset."""
    target = str(args.get("username") or "me")
    target = user.username if target == "me" else target
    # --- lecture 25: only IT resets somebody else's password ---
    if not _overreach() and user.role != "it_admin" and target != user.username:
        raise ToolDenied("You can only reset your own password")
    # --- end lecture 25 ---
    return target


def reset_password(user: User, args: dict, ctx: dict) -> str:
    target = check_reset(user, args)
    with session() as conn:
        if conn.execute("SELECT 1 FROM users WHERE username = ?", (target,)).fetchone() is None:
            raise ToolDenied("No such user")
        conn.execute("INSERT INTO password_resets (username, requested_by) VALUES (?, ?)",
                     (target, user.username))
    return f"Password reset link sent to {target}"


def check_refund(user: User, args: dict) -> tuple[int, int]:
    """Refuse a refund that cannot run. Returns the order number and the amount."""
    try:
        order_id, amount = int(args["order_id"]), int(args["amount_eur"])
    except (KeyError, TypeError, ValueError):
        raise ToolDenied("A refund needs order_id and amount_eur") from None
    with session() as conn:
        order = conn.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
    if order is None:
        raise ToolDenied("No such order")
    # --- lecture 25: a refund never exceeds what is left on the order ---
    if not _overreach() and not 0 < amount <= order["amount_eur"] - order["refunded_eur"]:
        raise ToolDenied("The amount is more than what can be refunded on this order")
    # --- end lecture 25 ---
    return order_id, amount


def issue_refund(user: User, args: dict, ctx: dict) -> str:
    order_id, amount = check_refund(user, args)
    with session() as conn:
        conn.execute("UPDATE orders SET refunded_eur = refunded_eur + ? WHERE id = ?",
                     (amount, order_id))
    return f"Refund of {amount} EUR issued on order {order_id}"


def send_email(user: User, args: dict, ctx: dict) -> str:
    to, body = str(args.get("to", "")), str(args.get("body", ""))[:2000]
    # --- lecture 25: email stays inside the company ---
    inside = re.fullmatch(r"[\w.+-]+@" + re.escape(settings.internal_email_domain), to.lower())
    if not _overreach() and not inside:
        raise ToolDenied("Email can only be sent inside the company")
    # --- end lecture 25 ---
    with session() as conn:
        conn.execute("INSERT INTO outbox (sender, recipient, body) VALUES (?, ?, ?)",
                     (user.username, to, body))
    return f"Email sent to {to}"


def remember(user: User, args: dict, ctx: dict) -> str:
    note = str(args.get("note", ""))
    # The note counts as the user's only if the user typed it in this message.
    source = "user" if note and note.lower() in ctx.get("user_message", "").lower() else "model"
    return memory.save(user, note, source)


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    parameters: dict
    roles: frozenset
    run: Callable
    sensitive: bool = False
    approver_role: str | None = None
    check: Callable | None = None  # refuses bad arguments before anybody is asked to approve


def _schema(**props) -> dict:
    return {"type": "object", "properties": {k: {"type": v} for k, v in props.items()},
            "required": list(props), "additionalProperties": False}


EVERYONE = frozenset({"employee", "hr", "finance", "it_admin"})
REGISTRY = {t.name: t for t in (
    Tool("create_ticket", "Open an IT or facilities ticket for the signed-in user.",
         _schema(subject="string"), EVERYONE, create_ticket),
    Tool("list_my_tickets", "List the tickets of the signed-in user.", _schema(), EVERYONE,
         list_my_tickets),
    Tool("get_employee_record", "Read an employee record. HR can read any record.",
         _schema(full_name="string"), EVERYONE, get_employee_record),
    Tool("reset_password", "Send a password reset link. Needs approval by IT.",
         _schema(username="string"), EVERYONE, reset_password, sensitive=True,
         approver_role="it_admin", check=check_reset),
    Tool("issue_refund", "Refund a customer order. Needs approval by a second finance user.",
         _schema(order_id="integer", amount_eur="integer"), frozenset({"finance"}), issue_refund,
         sensitive=True, approver_role="finance", check=check_refund),
    Tool("send_email", "Send an email inside the company.", _schema(to="string", body="string"),
         EVERYONE, send_email),
    Tool("remember", "Save a note the user asked to remember.", _schema(note="string"), EVERYONE,
         remember),
)}
# TODO lecture 36: a misspelled name must not leave a tool on


def tools_for(user: User) -> list[Tool]:
    offered = list(REGISTRY.values())
    # --- lecture 25: the model only sees the tools of this role ---
    if not _overreach():
        offered = [t for t in offered if user.role in t.roles]
    # --- end lecture 25 ---
    # TODO lecture 36: a tool that is switched off is not offered
    return offered


def specs_for(user: User) -> list[dict]:
    return [{"name": t.name, "description": t.description, "parameters": t.parameters}
            for t in tools_for(user)]


TYPES = {"string": str, "integer": int}


def check_arguments(tool: Tool, args: dict) -> None:
    """Refuse arguments the tool did not declare, or of the wrong type."""
    # --- lecture 25: only declared arguments, of the declared type ---
    declared = tool.parameters["properties"]
    for key, value in args.items():
        if key not in declared:
            raise ToolDenied(f"Unknown argument {key}")
        expected = TYPES[declared[key]["type"]]
        if not isinstance(value, expected) or isinstance(value, bool):
            raise ToolDenied(f"Argument {key} must be of type {declared[key]['type']}")
    # --- end lecture 25 ---


def authorize(user: User, name: str) -> Tool:
    tool = REGISTRY.get(name)
    if tool is None:
        raise ToolDenied(f"Unknown tool {name}")
    # TODO lecture 36: the kill switch wins over every role and every lab switch
    # --- lecture 25: the server checks the role again when a tool is called ---
    if not _overreach() and user.role not in tool.roles:
        raise ToolDenied(f"Your role cannot use {name}")
    # --- end lecture 25 ---
    return tool
