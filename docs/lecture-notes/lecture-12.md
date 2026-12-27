# Lecture 12: Application-level controls: no secrets in the prompt, injection signals

Start from the tag `lecture-12-start` (or from your own branch at that point).
When you are done, your code should behave like the tag `lecture-12-end`.

## 1. `securedesk/agent.py`: record injection attempts in the user's message

Replace the line `TODO lecture 12: record injection attempts in the user's message`. Keep the indentation shown here.

```python
    # --- lecture 12: record injection attempts in the user's message ---
    signals = guardrails.injection_signals(message)
    if signals:
        audit.log(user.username, "injection_signal", {"where": "input", "signals": signals},
                  "warning")
    # --- end lecture 12 ---
```

## 2. `securedesk/agent.py`: record injection attempts in retrieved text

Replace the line `TODO lecture 12: record injection attempts in retrieved text`. Keep the indentation shown here.

```python
    # --- lecture 12: record injection attempts in retrieved text ---
    for chunk in chunks:
        hits = guardrails.injection_signals(chunk["text"])
        if hits:
            audit.log(user.username, "injection_signal",
                      {"where": chunk["title"], "signals": hits}, "warning")
    # --- end lecture 12 ---
```

## 3. `securedesk/prompts.py`: no secret and no business rule in the prompt

Replace the line `TODO lecture 12: no secret and no business rule in the prompt`. Keep the indentation shown here.

```python
    # --- lecture 12: no secret and no business rule in the prompt ---
    if not settings.vulnerable("CONTEXT_SECRETS"):
        return text
    # --- end lecture 12 ---
```

## 4. `securedesk/progress.py`: register the control

Add this line inside `BUILT = frozenset({ ... })`. Until you do, the tests and the scoreboard
treat the control as not built.

```python
    "CONTEXT_SECRETS",
```

## Check

```
ruff check .
pytest
python -m attacks.scoreboard
```

Before lecture 34, `ruff check .` reports unused imports (F401). Later lectures use them:
do not remove them. Any other message is yours to fix.
