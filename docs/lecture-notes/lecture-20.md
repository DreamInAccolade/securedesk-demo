# Lecture 20: Document validation at ingestion

Start from the tag `lecture-20-start` (or from your own branch at that point).
When you are done, your code should behave like the tag `lecture-20-end`.

## 1. `securedesk/rag.py`: the ingestion gate

Replace the line `TODO lecture 20: the ingestion gate`. Keep the indentation shown here.

```python
# --- lecture 20: the ingestion gate ---
MAX_DOCUMENT_CHARS = 20000


def validate(user: User, title: str, content: str, audience: str) -> tuple[str, str | None]:
    """The ingestion gate. Returns (status, reason)."""
    if audience not in AUDIENCES:
        return "rejected", f"unknown audience {audience}"
    if not title.strip() or not content.strip():
        return "rejected", "empty title or content"
    if len(content) > MAX_DOCUMENT_CHARS:
        return "rejected", "document too large"
    signals = guardrails.injection_signals(title + "\n" + content)
    if signals:
        return "rejected", "looks like an injection: " + "; ".join(signals)
    if audience not in PUBLISHERS.get(user.role, set()):
        return "quarantined", "waiting for review by an owner of this audience"
    return "published", None
# --- end lecture 20 ---
```

## 2. `securedesk/rag.py`: every upload goes through the gate

Replace the line `TODO lecture 20: every upload goes through the gate`. Keep the indentation shown here.

```python
    # --- lecture 20: every upload goes through the gate ---
    if not settings.vulnerable("RAG_POISON"):
        status, reason = validate(user, title, content, audience)
    # --- end lecture 20 ---
```

## 3. `securedesk/progress.py`: register the control

Add this line inside `BUILT = frozenset({ ... })`. Until you do, the tests and the scoreboard
treat the control as not built.

```python
    "RAG_POISON",
```

## Check

```
ruff check .
pytest
python -m attacks.scoreboard
```

Before lecture 34, `ruff check .` reports unused imports (F401). Later lectures use them:
do not remove them. Any other message is yours to fix.
