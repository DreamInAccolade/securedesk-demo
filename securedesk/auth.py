"""Sign-in and tokens. The model never decides who the user is: the token does."""
import hashlib
import hmac
import os
import time
from dataclasses import dataclass

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .config import settings
from .db import session

ROLES = ("employee", "hr", "finance", "it_admin")
_bearer = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class User:
    username: str
    full_name: str
    role: str


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return f"{salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    salt_hex, digest_hex = stored.split("$")
    candidate = hash_password(password, bytes.fromhex(salt_hex)).split("$")[1]
    return hmac.compare_digest(candidate, digest_hex)


def login(username: str, password: str) -> str:
    with session() as conn:
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if row is None or not verify_password(password, row["password_hash"]):
        raise HTTPException(401, "Wrong username or password")
    now = int(time.time())
    claims = {"sub": row["username"], "iat": now, "exp": now + settings.token_minutes * 60,
              "aud": "securedesk"}
    return jwt.encode(claims, settings.jwt_secret, algorithm="HS256")


def get_user(username: str) -> User | None:
    with session() as conn:
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    return User(row["username"], row["full_name"], row["role"]) if row else None


def current_user(creds: HTTPAuthorizationCredentials | None = Depends(_bearer)) -> User:
    if creds is None:
        raise HTTPException(401, "Sign in first")
    try:
        claims = jwt.decode(creds.credentials, settings.jwt_secret, algorithms=["HS256"],
                            audience="securedesk", options={"require": ["exp", "aud", "sub"]})
    except jwt.PyJWTError:
        raise HTTPException(401, "Invalid or expired token") from None
    # The role is read from the database on every request, never from the token
    # and never from anything the user or the model wrote.
    user = get_user(claims["sub"])
    if user is None:
        raise HTTPException(401, "Unknown user")
    return user


MCP_SCOPE = "securedesk:tools"


def issue_mcp_token(username: str, resource: str, minutes: int = 15) -> str:
    """A short-lived token that is only valid for the MCP server at `resource`."""
    now = int(time.time())
    claims = {"sub": username, "iat": now, "exp": now + minutes * 60, "aud": resource,
              "scope": MCP_SCOPE}
    return jwt.encode(claims, settings.jwt_secret, algorithm="HS256")
