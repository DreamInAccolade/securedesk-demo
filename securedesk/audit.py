"""Security events. Everything written here is redacted first, unless PII_OUTPUT is on."""
import json

from . import redaction
from .config import settings
from .db import session

MAX_DETAIL = 2000  # a longer detail is cut, and stays valid JSON


def log(actor: str, event: str, detail: dict | str, severity: str = "info") -> None:
    text = detail if isinstance(detail, str) else json.dumps(detail, ensure_ascii=False)
    # --- lecture 16: nothing sensitive is written to the log ---
    if not settings.vulnerable("PII_OUTPUT"):
        text = redaction.redact(text, role=None).text
    # --- end lecture 16 ---
    with session() as conn:
        conn.execute(
            "INSERT INTO audit (actor, event, severity, detail) VALUES (?, ?, ?, ?)",
            (actor, event, severity, text if len(text) <= MAX_DETAIL else json.dumps(
                {"cut": True, "start": text[:MAX_DETAIL - 100]}, ensure_ascii=False)),
        )


def recent(limit: int = 100) -> list[dict]:
    with session() as conn:
        rows = conn.execute("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


def count(event: str) -> int:
    with session() as conn:
        return conn.execute("SELECT COUNT(*) FROM audit WHERE event = ?", (event,)).fetchone()[0]


def main() -> None:
    """Print the latest security events:  python -m securedesk.audit --event injection_signal"""
    import argparse

    parser = argparse.ArgumentParser(description="Show the latest SecureDesk security events.")
    parser.add_argument("--event", default=None, help="only this event, for example injection_signal")
    parser.add_argument("--last", type=int, default=10, help="how many events (default 10)")
    args = parser.parse_args()
    rows = [r for r in recent(1000) if args.event in (None, r["event"])][:args.last]
    for r in reversed(rows):
        print(f"{r['id']:>4}  {r['severity']:<8} {r['actor']:<14} {r['event']:<20} {r['detail'][:160]}")
    if not rows:
        print("No matching event.")


if __name__ == "__main__":
    main()
