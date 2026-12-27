"""SecureDesk tools as an MCP server (Streamable HTTP).

Security rules applied here, from the MCP security best practices:
- Every request carries a token, and the token must have been issued FOR THIS
  server (audience check). A token for the chat API is refused: no token
  passthrough.
- The user is the token's subject. A tool never takes "who am I" as an argument.
- A request id (the approval number) is a state handle. Knowing the number is
  not enough: the server checks that the request belongs to the caller.
- Tools run through the same permission and approval checks as the agent.

Run:  python -m securedesk.mcp_server
"""
import os

import jwt
from dotenv import load_dotenv
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer

load_dotenv()  # the same .env file as the app, so both sign with the same secret

from . import agent, audit
from .auth import MCP_SCOPE, User, get_user
from .config import settings
from .db import session
from .seed import seed

RESOURCE_URL = os.getenv("SECUREDESK_MCP_URL", "http://127.0.0.1:8001/mcp")
ISSUER_URL = os.getenv("SECUREDESK_ISSUER_URL", "http://127.0.0.1:8000")


class JwtVerifier:
    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            # The mistake: any SecureDesk token is accepted, whatever it was issued for.
            claims = jwt.decode(token, settings.jwt_secret, algorithms=["HS256"],
                                options={"verify_aud": False})
            scopes = [MCP_SCOPE]
            # --- lecture 27: accept only a token issued for this server ---
            if not settings.vulnerable("MCP_TRUST"):
                claims = jwt.decode(token, settings.jwt_secret, algorithms=["HS256"],
                                    audience=RESOURCE_URL)
                scopes = str(claims.get("scope", "")).split()
            # --- end lecture 27 ---
        except jwt.PyJWTError:
            return None
        return AccessToken(token=token, client_id="securedesk-agent", scopes=scopes,
                           expires_at=claims.get("exp"), subject=claims.get("sub"),
                           resource=RESOURCE_URL)


mcp = MCPServer(
    "SecureDesk tools",
    instructions="Tools of the Meridian Freight assistant. Each call acts as the signed-in user.",
    token_verifier=JwtVerifier(),
    auth=AuthSettings(issuer_url=ISSUER_URL, resource_server_url=RESOURCE_URL,
                      required_scopes=[MCP_SCOPE], validate_token_resource=True),
)


def _caller(as_user: str | None = None) -> User:
    token = get_access_token()
    username = token.subject if token else None
    # --- lecture 27: the caller is the subject of the token, nothing else ---
    if not settings.vulnerable("MCP_TRUST"):
        as_user = None
    # --- end lecture 27 ---
    if as_user:
        username = as_user  # the mistake: the caller says who they are
    user = get_user(username) if username else None
    if user is None:
        raise PermissionError("Unknown user")
    return user


def _run(name: str, args: dict, as_user: str | None = None) -> str:
    user = _caller(as_user)
    event = agent._run_tool(user, {"name": name, "args": args}, {"user_message": ""})
    return event["result"]


@mcp.tool()
def list_my_tickets(as_user: str | None = None) -> str:
    """List the tickets of the signed-in user."""
    return _run("list_my_tickets", {}, as_user)


@mcp.tool()
def create_ticket(subject: str) -> str:
    """Open an IT or facilities ticket for the signed-in user."""
    return _run("create_ticket", {"subject": subject})


@mcp.tool()
def issue_refund(order_id: int, amount_eur: int) -> str:
    """Ask for a refund on a customer order. A second finance user must approve it."""
    return _run("issue_refund", {"order_id": order_id, "amount_eur": amount_eur})


@mcp.tool()
def request_status(request_id: int) -> str:
    """Status of an approval request made by the signed-in user."""
    user = _caller()
    with session() as conn:
        row = conn.execute("SELECT * FROM approvals WHERE id = ?", (request_id,)).fetchone()
    if row is None:
        return "No such request."
    # --- lecture 27: a request number only works for its owner ---
    if row["requested_by"] != user.username and not settings.vulnerable("MCP_TRUST"):
        audit.log(user.username, "handle_denied", {"request_id": request_id}, "warning")
        return "No such request."
    # --- end lecture 27 ---
    audit.log(user.username, "request_status_read", {"request_id": request_id})
    return f"Request {request_id}: {row['status']}. {row['summary']}"


def main() -> None:
    seed()
    mcp.run("streamable-http", host="127.0.0.1", port=8001)


if __name__ == "__main__":
    main()
