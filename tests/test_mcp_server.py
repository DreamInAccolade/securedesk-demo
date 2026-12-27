"""The MCP server over real HTTP: token audience, identity and state handles."""
import asyncio
import socket
import threading
import time

import httpx2
import pytest
import uvicorn
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from securedesk import auth, mcp_server
from securedesk.config import settings
from securedesk.progress import BUILT

pytestmark = pytest.mark.skipif("MCP_TRUST" not in BUILT or "NO_APPROVAL" not in BUILT,
                                reason="the MCP controls are not built yet")


@pytest.fixture
def server(lab):
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    app = mcp_server.mcp.streamable_http_app(host="127.0.0.1")
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=srv.run, daemon=True)
    thread.start()
    while not srv.started:
        time.sleep(0.02)
    yield f"http://127.0.0.1:{port}/mcp"
    srv.should_exit = True
    thread.join(timeout=5)


def call(url: str, token: str, tool: str, args: dict) -> str:
    async def go():
        http = httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"})
        async with http, Client(streamable_http_client(url, http_client=http)) as client:
            result = await client.call_tool(tool, args)
            return result.content[0].text
    return asyncio.run(go())


def mcp_token(username: str) -> str:
    return auth.issue_mcp_token(username, mcp_server.RESOURCE_URL)


def test_tool_acts_as_the_token_subject(lab, server):
    assert "Laptop battery" in call(server, mcp_token("alice.martin"), "list_my_tickets", {})


def test_caller_cannot_name_another_user(lab, server):
    text = call(server, mcp_token("alice.martin"), "list_my_tickets", {"as_user": "bruno.keller"})
    assert "Badge" not in text and "Laptop battery" in text


def test_no_token_is_refused(lab, server):
    r = httpx2.post(server, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert r.status_code == 401


def test_refund_goes_to_approval_and_handle_is_bound(lab, server):
    text = call(server, mcp_token("felix.moreau"), "issue_refund",
                {"order_id": 2, "amount_eur": 100})
    assert "Waiting for approval (request 1)" in text
    mine = call(server, mcp_token("felix.moreau"), "request_status", {"request_id": 1})
    assert "pending" in mine
    other = call(server, mcp_token("alice.martin"), "request_status", {"request_id": 1})
    assert other == "No such request."


def test_vulnerable_server_trusts_the_caller(lab, server):
    settings.vulns = {"MCP_TRUST"}
    api_token = lab.headers("alice.martin")["Authorization"].split()[1]
    text = call(server, api_token, "list_my_tickets", {"as_user": "bruno.keller"})
    assert "Badge" in text


def test_token_for_another_audience_gets_401(lab, server):
    api_token = lab.headers("alice.martin")["Authorization"].split()[1]
    r = httpx2.post(server, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                    headers={"Authorization": f"Bearer {api_token}"})
    assert r.status_code == 401
