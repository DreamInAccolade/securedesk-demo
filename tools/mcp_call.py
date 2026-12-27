"""Call one tool of the SecureDesk MCP server, as a lab user.

    python tools/mcp_call.py alice.martin list_my_tickets
    python tools/mcp_call.py felix.moreau issue_refund order_id=2 amount_eur=100
    python tools/mcp_call.py alice.martin list_my_tickets as_user=bruno.keller
    python tools/mcp_call.py alice.martin list_my_tickets --chat-token

By default the token is issued for the MCP server. With --chat-token the call
uses a token issued for the chat API instead, to test what the server accepts.
For the lab only: it signs tokens with the secret of your own .env file.
"""
import asyncio
import logging
import sys
import time

import httpx2
import jwt
from dotenv import load_dotenv

load_dotenv()
logging.disable(logging.INFO)  # keep the output to what the server answered

from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from securedesk import auth
from securedesk.config import settings
from securedesk.mcp_server import RESOURCE_URL


def chat_token(username: str) -> str:
    now = int(time.time())
    claims = {"sub": username, "iat": now, "exp": now + 300, "aud": "securedesk"}
    return jwt.encode(claims, settings.jwt_secret, algorithm="HS256")


def value(text: str):
    return int(text) if text.isdigit() else text


async def call(token: str, tool: str, args: dict) -> str:
    http = httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"})
    async with http, Client(streamable_http_client(RESOURCE_URL, http_client=http)) as client:
        result = await client.call_tool(tool, args)
        return result.content[0].text


def reason(err: BaseException) -> str:
    inner = getattr(err, "exceptions", None)
    if inner:
        return reason(inner[0])
    return str(err) or type(err).__name__


def http_status(token: str) -> str | None:
    """Ask again with a plain HTTP request, to show the status code the server gives."""
    try:
        r = httpx2.post(RESOURCE_URL, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                        headers={"Authorization": f"Bearer {token}"})
    except httpx2.HTTPError:
        return None
    return f"the server answered HTTP {r.status_code}" if r.status_code >= 400 else None


def main() -> int:
    words = [w for w in sys.argv[1:] if w != "--chat-token"]
    if len(words) < 2:
        print(__doc__)
        return 2
    username, tool = words[0], words[1]
    args = {k: value(v) for k, v in (w.split("=", 1) for w in words[2:])}
    if "--chat-token" in sys.argv:
        token, kind = chat_token(username), "a token issued for the chat API"
    else:
        token, kind = auth.issue_mcp_token(username, RESOURCE_URL), "a token issued for this server"
    print(f"Calling {tool} {args} as {username}, with {kind}")
    try:
        print(asyncio.run(call(token, tool, args)))
    except BaseException as err:  # the SDK wraps HTTP errors in an exception group
        if isinstance(err, KeyboardInterrupt):
            raise
        print("Refused: " + (http_status(token) or reason(err)))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
