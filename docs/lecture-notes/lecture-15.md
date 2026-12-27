# Lecture 15: Secrets out of the code, secret scanner

Start from the tag `lecture-15-start` (or from your own branch at that point).
When you are done, your code should behave like the tag `lecture-15-end`.

## 1. `securedesk/config.py`: the partner key comes from the environment

Replace two lines: the line `# TODO lecture 15: the partner key comes from the environment` and the line under it, which starts with `partner_api_key` (the hard-coded value).

```python
    # --- lecture 15: the partner key comes from the environment ---
    # A secret is read from the environment by the code that needs it.
    # It is never written in the code and never placed in a prompt.
    partner_api_key: str = field(default_factory=lambda: os.getenv("PARTNER_API_KEY", ""))
    # --- end lecture 15 ---
```

## 2. `securedesk/config.py`: refuse to start with a weak signing secret

Replace the line `TODO lecture 15: refuse to start with a weak signing secret`. Keep the indentation shown here.

```python
        # --- lecture 15: refuse to start with a weak signing secret ---
        configured = os.getenv("SECUREDESK_JWT_SECRET")
        if configured is not None and len(configured) < MIN_SECRET_CHARS:
            raise SystemExit(f"SECUREDESK_JWT_SECRET must have at least {MIN_SECRET_CHARS} "
                             "characters. Create one with: python -c "
                             '"import secrets; print(secrets.token_urlsafe(48))"')
        # --- end lecture 15 ---
```

## 3. `tools/secretscan.py`: a small secret scanner

Replace the line `TODO lecture 15: a small secret scanner`. Keep the indentation shown here.

```python
# --- lecture 15: a small secret scanner ---
import re
import subprocess
import sys
from pathlib import Path

RULES = {
    "partner API key": re.compile(r"\bmf-(?:live|test)-[A-Za-z0-9]{16,}\b"),
    "JSON Web Token": re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    "private key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "hard-coded credential": re.compile(
        r"(?i)\b(?:password|passwd|secret|api_?key|token)\w*\s*[:=]\s*[\"'][^\"'\s]{8,}[\"']"),
}
ALLOW = "secretscan: allow"


def scan(root: Path) -> list[tuple[str, int, str]]:
    listed = subprocess.run(["git", "ls-files"], cwd=root, capture_output=True, text=True,
                            check=True).stdout.split("\n")
    findings = []
    for name in filter(None, listed):
        try:
            lines = (root / name).read_text(encoding="utf-8").splitlines()
        except (UnicodeDecodeError, OSError):
            continue  # binary or unreadable file
        for number, line in enumerate(lines, 1):
            if ALLOW in line:
                continue
            findings += [(name, number, rule) for rule, pattern in RULES.items()
                         if pattern.search(line)]
    return findings


def main() -> int:
    findings = scan(Path(__file__).resolve().parent.parent)
    for name, number, rule in findings:
        # The value itself is not printed: a scanner must not copy secrets into logs.
        print(f"{name}:{number}: {rule}")
    print(f"{len(findings)} possible secret(s) found." if findings else "No secret found.")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
# --- end lecture 15 ---
```

## Check

```
ruff check .
pytest
python -m attacks.scoreboard
```

Before lecture 34, `ruff check .` reports unused imports (F401). Later lectures use them:
do not remove them. Any other message is yours to fix.
