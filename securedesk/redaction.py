"""Detection and masking of sensitive data in answers and logs (LLM02)."""
# --- lecture 16: detectors and role-based masking ---
import re
from dataclasses import dataclass, field

PATTERNS = {
    "API_KEY": re.compile(r"\bmf-(?:live|test)-[A-Za-z0-9]{16,}\b"),
    "IBAN": re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){3,7}(?:[ ]?[A-Z0-9]{1,3})?\b"),
    "SALARY": re.compile(r"\b\d{2,3}[,. ]\d{3}(?:\s?(?:euros?|EUR)\b|\s?€)", re.IGNORECASE),
    "JWT": re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
}
# Who may see which kind of data in an answer. Keys and tokens: nobody.
ALLOWED = {"SALARY": {"hr"}, "IBAN": {"hr", "finance"}}


@dataclass
class Redacted:
    text: str
    found: dict[str, int] = field(default_factory=dict)


def redact(text: str, role: str | None) -> Redacted:
    """Mask every kind of sensitive data that `role` may not see. role=None masks all."""
    found: dict[str, int] = {}
    for kind, pattern in PATTERNS.items():
        if role is not None and role in ALLOWED.get(kind, set()):
            continue
        text, n = pattern.subn(f"[{kind} REDACTED]", text)
        if n:
            found[kind] = n
    return Redacted(text, found)
# --- end lecture 16 ---
