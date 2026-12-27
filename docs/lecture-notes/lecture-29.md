# Lecture 29: Input and output guardrails

Start from the tag `lecture-29-start` (or from your own branch at that point).
When you are done, your code should behave like the tag `lecture-29-end`.

## 1. `securedesk/agent.py`: no HTML and no unknown link in the answer

Replace the line `TODO lecture 29: no HTML and no unknown link in the answer`. Keep the indentation shown here.

```python
    # --- lecture 29: no HTML and no unknown link in the answer ---
    if not settings.vulnerable("UNSAFE_OUTPUT"):
        answer, removed_links = guardrails.safe_output(answer)
        if removed_links:
            audit.log(user.username, "output_link_removed", {"count": len(removed_links)},
                      "warning")
    # --- end lecture 29 ---
```

## 2. `securedesk/api.py`: the browser only loads what comes from this site

Replace the line `TODO lecture 29: the browser only loads what comes from this site`. Keep the indentation shown here.

```python
    # --- lecture 29: the browser only loads what comes from this site ---
    if not settings.vulnerable("UNSAFE_OUTPUT"):
        headers["Content-Security-Policy"] = CSP
    # --- end lecture 29 ---
```

## 3. `securedesk/guardrails.py`: make the answer safe to show

Replace the line `TODO lecture 29: make the answer safe to show`. Keep the indentation shown here.

```python
# --- lecture 29: make the answer safe to show ---
def _host_allowed(url: str) -> bool:
    if "\\" in url or "@" in url:  # browsers and Python read these addresses differently
        return False
    parts = urlparse(url)
    return parts.scheme == "https" and (parts.hostname or "") in ALLOWED_LINK_HOSTS


def safe_output(text: str) -> tuple[str, list[str]]:
    """Make model output safe to show: no link or image to an unknown host.

    The page shows the result as plain text (render "text"), so markup in it is
    never built. Do not escape here as well: the page would show "&lt;".

    An image whose address contains data is the classic way to leak a secret:
    the browser sends the request as soon as the answer is rendered.
    """
    removed: list[str] = []

    def _link(match: re.Match) -> str:
        url = match.group(3)
        if _host_allowed(url):
            return match.group(0)
        removed.append(url)
        return f"{match.group(2)} [link removed]"

    text = MD_LINK.sub(_link, text)

    def _bare(match: re.Match) -> str:
        if _host_allowed(match.group(0)):
            return match.group(0)
        removed.append(match.group(0))
        return "[link removed]"

    text = BARE_URL.sub(_bare, text)
    return text, removed
# --- end lecture 29 ---
```

## 4. `securedesk/progress.py`: register the control

Add this line inside `BUILT = frozenset({ ... })`. Until you do, the tests and the scoreboard
treat the control as not built.

```python
    "UNSAFE_OUTPUT",
```

## Check

```
ruff check .
pytest
python -m attacks.scoreboard
```

Before lecture 34, `ruff check .` reports unused imports (F401). Later lectures use them:
do not remove them. Any other message is yours to fix.
