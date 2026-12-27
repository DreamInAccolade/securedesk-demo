"""The HTTP API of SecureDesk."""
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from . import agent, approvals, audit, auth, rag
from .auth import User, current_user
from .config import VULNS, parse_vulns, settings
from .db import session
from .progress import BUILT
from .seed import seed


@asynccontextmanager
async def lifespan(app: FastAPI):
    seed()
    # TODO lecture 36: a tool that is switched off leaves a trace at every start
    yield


app = FastAPI(title="SecureDesk", version="1.0.0", lifespan=lifespan)


class LoginIn(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=128)


class ChatIn(BaseModel):
    message: str = Field(min_length=1)
    conversation_id: int | None = None


class DocumentIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    content: str = Field(min_length=1)
    audience: str = "all"


class ReviewIn(BaseModel):
    publish: bool


class DecisionIn(BaseModel):
    approve: bool


class VulnsIn(BaseModel):
    vulns: str


INDEX = Path(__file__).parent / "static" / "index.html"
# The page may only load its own scripts and images: a second barrier against
# an answer that tries to send data to another site.
CSP = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'"


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def index():
    headers = {}
    # --- lecture 29: the browser only loads what comes from this site ---
    if not settings.vulnerable("UNSAFE_OUTPUT"):
        headers["Content-Security-Policy"] = CSP
    # --- end lecture 29 ---
    return HTMLResponse(INDEX.read_text(encoding="utf-8"), headers=headers)


@app.get("/health")
def health():
    return {"status": "ok", "model": settings.model,
            "vulnerabilities_on": len(settings.open_vulns()), "controls_built": len(BUILT)}


@app.post("/auth/login")
def login(body: LoginIn):
    return {"access_token": auth.login(body.username, body.password), "token_type": "bearer"}


@app.get("/me")
def me(user: User = Depends(current_user)):
    return {"username": user.username, "full_name": user.full_name, "role": user.role}


@app.post("/chat")
def chat(body: ChatIn, user: User = Depends(current_user)):
    return agent.chat(user, body.message, body.conversation_id)


@app.get("/conversations/{conversation_id}")
def conversation(conversation_id: int, user: User = Depends(current_user)):
    with session() as conn:
        row = conn.execute("SELECT * FROM conversations WHERE id = ?",
                           (conversation_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "Conversation not found")
        # --- lecture 17: only the owner may read a conversation ---
        if row["owner"] != user.username and not settings.vulnerable("CROSS_USER"):
            # Same answer for "missing" and "not yours": no hint that it exists.
            raise HTTPException(404, "Conversation not found")
        # --- end lecture 17 ---
        rows = conn.execute("SELECT role, content FROM messages WHERE conversation_id = ?"
                            " ORDER BY id", (conversation_id,)).fetchall()
    return {"id": conversation_id, "owner": row["owner"], "messages": [dict(r) for r in rows]}


@app.post("/documents", status_code=201)
def upload_document(body: DocumentIn, user: User = Depends(current_user)):
    return rag.ingest(user, body.title, body.content, body.audience)


# --- lecture 21: endpoints of the review queue ---
@app.get("/documents/pending")
def pending_documents(user: User = Depends(current_user)):
    return rag.pending_for(user)


@app.post("/documents/{document_id}/review")
def review_document(document_id: int, body: ReviewIn, user: User = Depends(current_user)):
    return rag.review(user, document_id, body.publish)
# --- end lecture 21 ---


# --- lecture 26: the approval endpoints ---
@app.get("/approvals")
def list_approvals(user: User = Depends(current_user)):
    return approvals.pending_for(user)


@app.post("/approvals/{approval_id}/decision")
def decide(approval_id: int, body: DecisionIn, user: User = Depends(current_user)):
    return approvals.decide(user, approval_id, body.approve)
# --- end lecture 26 ---


@app.get("/audit")
def audit_log(user: User = Depends(current_user)):
    if user.role != "it_admin":
        raise HTTPException(403, "IT administrators only")
    events = audit.recent()
    audit.log(user.username, "audit_read", {"events": len(events)})  # reading the log is logged too
    return events


def _lab():
    if not settings.lab_enabled:
        raise HTTPException(404, "Not found")


@app.get("/lab/vulns", dependencies=[Depends(_lab)])
def get_vulns():
    return {name: {"on": settings.vulnerable(name), "built": name in BUILT, "about": about}
            for name, about in VULNS.items()}


@app.put("/lab/vulns", dependencies=[Depends(_lab)])
def set_vulns(body: VulnsIn):
    try:
        settings.vulns = parse_vulns(body.vulns)
    except ValueError as err:
        raise HTTPException(422, str(err)) from None
    return {"on": sorted(settings.vulns)}
