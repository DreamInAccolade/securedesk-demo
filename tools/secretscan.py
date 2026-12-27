"""Look for secrets in the files tracked by git.

    python tools/secretscan.py

Exit code 1 when something is found, so a pipeline can stop a commit.
A line that ends with the comment `secretscan: allow` is skipped. Use it
only for values that are public on purpose, and say why on the same line.
"""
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
