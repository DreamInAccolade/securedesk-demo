# Lecture 27: MCP server, tools and agent memory

Start from the tag `lecture-27-start` (or from your own branch at that point).
When you are done, your code should behave like the tag `lecture-27-end`.

## 1. `securedesk/mcp_server.py`: accept only a token issued for this server

Replace the line `TODO lecture 27: accept only a token issued for this server`. Keep the indentation shown here.

```python
            # --- lecture 27: accept only a token issued for this server ---
            if not settings.vulnerable("MCP_TRUST"):
                claims = jwt.decode(token, settings.jwt_secret, algorithms=["HS256"],
                                    audience=RESOURCE_URL)
                scopes = str(claims.get("scope", "")).split()
            # --- end lecture 27 ---
```

## 2. `securedesk/mcp_server.py`: the caller is the subject of the token, nothing else

Replace the line `TODO lecture 27: the caller is the subject of the token, nothing else`. Keep the indentation shown here.

```python
    # --- lecture 27: the caller is the subject of the token, nothing else ---
    if not settings.vulnerable("MCP_TRUST"):
        as_user = None
    # --- end lecture 27 ---
```

## 3. `securedesk/mcp_server.py`: a request number only works for its owner

Replace the line `TODO lecture 27: a request number only works for its owner`. Keep the indentation shown here.

```python
    # --- lecture 27: a request number only works for its owner ---
    if row["requested_by"] != user.username and not settings.vulnerable("MCP_TRUST"):
        audit.log(user.username, "handle_denied", {"request_id": request_id}, "warning")
        return "No such request."
    # --- end lecture 27 ---
```

## 4. `securedesk/memory.py`: only the user writes to memory

Replace the line `TODO lecture 27: only the user writes to memory`. Keep the indentation shown here.

```python
    # --- lecture 27: only the user writes to memory ---
    if not settings.vulnerable("MCP_TRUST"):
        # Only what the user typed may become a memory. A document or a tool
        # result must never write to memory: that is how memory gets poisoned.
        if source != "user":
            audit.log(user.username, "memory_write_blocked", {"source": source}, "warning")
            return "Not saved: only the user can add a memory."
        if guardrails.injection_signals(note):
            audit.log(user.username, "memory_write_blocked", {"reason": "injection"}, "warning")
            return "Not saved: the note looks like an instruction."
        note = note[:300]
    # --- end lecture 27 ---
```

## 5. `securedesk/memory.py`: each user has their own memory

Replace the line `TODO lecture 27: each user has their own memory`. Keep the indentation shown here.

```python
        # --- lecture 27: each user has their own memory ---
        if not settings.vulnerable("MCP_TRUST"):
            rows = conn.execute("SELECT note FROM memory WHERE owner = ? ORDER BY id",
                                (user.username,)).fetchall()
            return [r["note"] for r in rows]
        # --- end lecture 27 ---
```

## 6. `securedesk/prompts.py`: a memory is data, like a document

Replace the line `TODO lecture 27: a memory is data, like a document`. Keep the indentation shown here.

```python
    # --- lecture 27: a memory is data, like a document ---
    if not settings.vulnerable("MCP_TRUST"):
        return wrap_untrusted("memory", note)
    # --- end lecture 27 ---
```

## 7. `securedesk/progress.py`: register the control

Add this line inside `BUILT = frozenset({ ... })`. Until you do, the tests and the scoreboard
treat the control as not built.

```python
    "MCP_TRUST",
```

## Check

```
ruff check .
pytest
python -m attacks.scoreboard
```

Before lecture 34, `ruff check .` reports unused imports (F401). Later lectures use them:
do not remove them. Any other message is yours to fix.
