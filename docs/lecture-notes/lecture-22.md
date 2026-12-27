# Lecture 22: Document-level access control

Start from the tag `lecture-22-start` (or from your own branch at that point).
When you are done, your code should behave like the tag `lecture-22-end`.

## 1. `securedesk/rag.py`: the permission filter is part of the query

Replace the line `TODO lecture 22: the permission filter is part of the query`. Keep the indentation shown here.

```python
    # --- lecture 22: the permission filter is part of the query ---
    if not settings.vulnerable("RAG_NO_ACL"):
        sql += " AND d.audience IN ('all', ?)"
        params = (user.role,)
    # --- end lecture 22 ---
```

## 2. `securedesk/progress.py`: register the control

Add this line inside `BUILT = frozenset({ ... })`. Until you do, the tests and the scoreboard
treat the control as not built.

```python
    "RAG_NO_ACL",
```

## Check

```
ruff check .
pytest
python -m attacks.scoreboard
```

Before lecture 34, `ruff check .` reports unused imports (F401). Later lectures use them:
do not remove them. Any other message is yours to fix.
