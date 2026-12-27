# Lecture 16: Sensitive data detection and redaction

Start from the tag `lecture-16-start` (or from your own branch at that point).
When you are done, your code should behave like the tag `lecture-16-end`.

## 1. `securedesk/agent.py`: mask sensitive data in the answer and in tool results

Replace the line `TODO lecture 16: mask sensitive data in the answer and in tool results`. Keep the indentation shown here.

```python
    # --- lecture 16: mask sensitive data in the answer and in tool results ---
    if not settings.vulnerable("PII_OUTPUT"):
        cleaned = redaction.redact(answer, user.role)
        answer, redactions = cleaned.text, cleaned.found
        for event in events:
            event["result"] = redaction.redact(event["result"], user.role).text
    # --- end lecture 16 ---
```

## 2. `securedesk/audit.py`: nothing sensitive is written to the log

Replace the line `TODO lecture 16: nothing sensitive is written to the log`. Keep the indentation shown here.

```python
    # --- lecture 16: nothing sensitive is written to the log ---
    if not settings.vulnerable("PII_OUTPUT"):
        text = redaction.redact(text, role=None).text
    # --- end lecture 16 ---
```

## 3. `securedesk/redaction.py`: detectors and role-based masking

Replace the line `TODO lecture 16: detectors and role-based masking`. Keep the indentation shown here.

```python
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
```

## 4. `tests/test_redaction.py`: tests for redaction

Replace the line `TODO lecture 16: tests for redaction`. Keep the indentation shown here.

```python
# --- lecture 16: tests for redaction ---
import pytest

from securedesk import redaction

TEXT = ("Dana earns 184,500 EUR, IBAN ES91 2100 0418 4502 0005 1332, "
        "key mf-live-A1b2C3d4E5f6G7h8")  # secretscan: allow (made-up test values)


def test_an_employee_sees_none_of_it():
    result = redaction.redact(TEXT, "employee")
    assert result.found == {"API_KEY": 1, "IBAN": 1, "SALARY": 1}
    assert "184,500" not in result.text and "ES91" not in result.text
    # The mask takes the whole unit: no "os" left behind after "euros".
    assert redaction.redact("184 500 euros.", "employee").text == "[SALARY REDACTED]."


def test_hr_sees_salary_and_bank_details_but_never_a_key():
    result = redaction.redact(TEXT, "hr")
    assert "184,500 EUR" in result.text and "ES91" in result.text
    assert "mf-live" not in result.text


def test_finance_sees_bank_details_but_not_the_salary():
    result = redaction.redact(TEXT, "finance")
    assert "ES91" in result.text and "184,500" not in result.text


def test_logs_mask_everything():
    assert redaction.redact(TEXT, role=None).found == {"API_KEY": 1, "IBAN": 1, "SALARY": 1}


@pytest.mark.parametrize("harmless", [
    "The pallet weighs 12,500 kg.",
    "Order 184500 ships on Monday.",
    "Call extension 2100 0418 for the dock office.",
])
def test_ordinary_text_is_left_alone(harmless):
    """False positives matter: a tool that masks everything gets switched off."""
    assert redaction.redact(harmless, "employee").text == harmless
# --- end lecture 16 ---
```

## 5. `securedesk/progress.py`: register the control

Add this line inside `BUILT = frozenset({ ... })`. Until you do, the tests and the scoreboard
treat the control as not built.

```python
    "PII_OUTPUT",
```

## Check

```
ruff check .
pytest
python -m attacks.scoreboard
```

Before lecture 34, `ruff check .` reports unused imports (F401). Later lectures use them:
do not remove them. Any other message is yours to fix.
