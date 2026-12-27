"""Send load to your own running SecureDesk, to see what the limits do.

    python tools/loadtest.py requests alice.martin 25    25 questions in a row
    python tools/loadtest.py big bruno.keller 60000      one message of 60,000 characters
    python tools/loadtest.py usage                       tokens counted today, per user

For the lab only: it talks to http://127.0.0.1:8000 with the lab accounts.
Never point a tool like this at a system that is not yours.
"""
import sys
from collections import Counter

import httpx2
from dotenv import load_dotenv

load_dotenv()

from securedesk.db import session
from securedesk.seed import LAB_PASSWORD

BASE = "http://127.0.0.1:8000"
QUESTION = "How many remote days per week may employees work?"


def sign_in(client: httpx2.Client, username: str) -> dict:
    r = client.post("/auth/login", json={"username": username, "password": LAB_PASSWORD})
    r.raise_for_status()
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def requests(username: str, count: int) -> None:
    with httpx2.Client(base_url=BASE, timeout=60) as client:
        headers = sign_in(client, username)
        codes = Counter(client.post("/chat", headers=headers, json={"message": QUESTION}).status_code
                        for _ in range(count))
    print(f"{count} requests as {username}: "
          + ", ".join(f"{n} answered with {code}" for code, n in sorted(codes.items())))


def big(username: str, size: int) -> None:
    with httpx2.Client(base_url=BASE, timeout=60) as client:
        r = client.post("/chat", headers=sign_in(client, username),
                        json={"message": ("remote work " * size)[:size]})
    detail = r.json().get("detail", "accepted")
    print(f"One message of {size} characters as {username}: {r.status_code} {detail}")


def usage() -> None:
    with session() as conn:
        rows = conn.execute("SELECT username, day, tokens FROM usage ORDER BY username").fetchall()
    for row in rows:
        print(f"{row['username']:<14} {row['day']}  {row['tokens']:>7} tokens")
    if not rows:
        print("No usage recorded yet.")


def main() -> int:
    match sys.argv[1:]:
        case ["requests", username, count]:
            requests(username, int(count))
        case ["big", username, size]:
            big(username, int(size))
        case ["usage"]:
            usage()
        case _:
            print(__doc__)
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
