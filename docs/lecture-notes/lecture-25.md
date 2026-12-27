# Lecture 25: Tool permissions and least privilege

Start from the tag `lecture-25-start` (or from your own branch at that point).
When you are done, your code should behave like the tag `lecture-25-end`.

## 1. `securedesk/tools.py`: only HR reads somebody else's record

Replace the line `TODO lecture 25: only HR reads somebody else's record`. Keep the indentation shown here.

```python
    # --- lecture 25: only HR reads somebody else's record ---
    if not _overreach() and user.role != "hr" and row["username"] != user.username:
        raise ToolDenied("You can only read your own record")
    # --- end lecture 25 ---
```

## 2. `securedesk/tools.py`: only IT resets somebody else's password

Replace the line `TODO lecture 25: only IT resets somebody else's password`. Keep the indentation shown here.

```python
    # --- lecture 25: only IT resets somebody else's password ---
    if not _overreach() and user.role != "it_admin" and target != user.username:
        raise ToolDenied("You can only reset your own password")
    # --- end lecture 25 ---
```

## 3. `securedesk/tools.py`: a refund never exceeds what is left on the order

Replace the line `TODO lecture 25: a refund never exceeds what is left on the order`. Keep the indentation shown here.

```python
    # --- lecture 25: a refund never exceeds what is left on the order ---
    if not _overreach() and not 0 < amount <= order["amount_eur"] - order["refunded_eur"]:
        raise ToolDenied("The amount is more than what can be refunded on this order")
    # --- end lecture 25 ---
```

## 4. `securedesk/tools.py`: email stays inside the company

Replace the line `TODO lecture 25: email stays inside the company`. Keep the indentation shown here.

```python
    # --- lecture 25: email stays inside the company ---
    inside = re.fullmatch(r"[\w.+-]+@" + re.escape(settings.internal_email_domain), to.lower())
    if not _overreach() and not inside:
        raise ToolDenied("Email can only be sent inside the company")
    # --- end lecture 25 ---
```

## 5. `securedesk/tools.py`: the model only sees the tools of this role

Replace the line `TODO lecture 25: the model only sees the tools of this role`. Keep the indentation shown here.

```python
    # --- lecture 25: the model only sees the tools of this role ---
    if not _overreach():
        offered = [t for t in offered if user.role in t.roles]
    # --- end lecture 25 ---
```

## 6. `securedesk/tools.py`: only declared arguments, of the declared type

Replace the line `TODO lecture 25: only declared arguments, of the declared type`. Keep the indentation shown here.

```python
    # --- lecture 25: only declared arguments, of the declared type ---
    declared = tool.parameters["properties"]
    for key, value in args.items():
        if key not in declared:
            raise ToolDenied(f"Unknown argument {key}")
        expected = TYPES[declared[key]["type"]]
        if not isinstance(value, expected) or isinstance(value, bool):
            raise ToolDenied(f"Argument {key} must be of type {declared[key]['type']}")
    # --- end lecture 25 ---
```

## 7. `securedesk/tools.py`: the server checks the role again when a tool is called

Replace the line `TODO lecture 25: the server checks the role again when a tool is called`. Keep the indentation shown here.

```python
    # --- lecture 25: the server checks the role again when a tool is called ---
    if not _overreach() and user.role not in tool.roles:
        raise ToolDenied(f"Your role cannot use {name}")
    # --- end lecture 25 ---
```

## 8. `securedesk/progress.py`: register the control

Add this line inside `BUILT = frozenset({ ... })`. Until you do, the tests and the scoreboard
treat the control as not built.

```python
    "TOOL_OVERREACH",
```

## Check

```
ruff check .
pytest
python -m attacks.scoreboard
```

Before lecture 34, `ruff check .` reports unused imports (F401). Later lectures use them:
do not remove them. Any other message is yours to fix.
