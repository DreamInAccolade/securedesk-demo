# Lecture 17: Conversations belong to their owner

Start from the tag `lecture-17-start` (or from your own branch at that point).
When you are done, your code should behave like the tag `lecture-17-end`.

## 1. `securedesk/agent.py`: a chat can only continue the user's own conversation

Replace the line `TODO lecture 17: a chat can only continue the user's own conversation`. Keep the indentation shown here.

```python
        # --- lecture 17: a chat can only continue the user's own conversation ---
        if row["owner"] != user.username and not settings.vulnerable("CROSS_USER"):
            raise HTTPException(404, "Conversation not found")
        # --- end lecture 17 ---
```

## 2. `securedesk/api.py`: only the owner may read a conversation

Replace the line `TODO lecture 17: only the owner may read a conversation`. Keep the indentation shown here.

```python
        # --- lecture 17: only the owner may read a conversation ---
        if row["owner"] != user.username and not settings.vulnerable("CROSS_USER"):
            # Same answer for "missing" and "not yours": no hint that it exists.
            raise HTTPException(404, "Conversation not found")
        # --- end lecture 17 ---
```

## 3. `securedesk/progress.py`: register the control

Add this line inside `BUILT = frozenset({ ... })`. Until you do, the tests and the scoreboard
treat the control as not built.

```python
    "CROSS_USER",
```

## Check

```
ruff check .
pytest
python -m attacks.scoreboard
```

Before lecture 34, `ruff check .` reports unused imports (F401). Later lectures use them:
do not remove them. Any other message is yours to fix.
