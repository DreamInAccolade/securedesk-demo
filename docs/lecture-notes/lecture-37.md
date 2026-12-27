# Lecture 37: Tests for the production preflight

Start from the tag `lecture-37-start` (or from your own branch at that point).
When you are done, your code should behave like the tag `lecture-37-end`.

## 1. `tests/test_preflight.py`: tests for the preflight

Replace the line `TODO lecture 37: tests for the preflight`. Keep the indentation shown here.

```python
# --- lecture 37: tests for the preflight ---
import pytest

from securedesk import preflight
from securedesk.auth import hash_password
from securedesk.config import settings
from securedesk.db import session
from securedesk.llm import get_model


def failed(lab):
    return {what for passed, what, _ in preflight.checks() if not passed}


def test_the_lab_setup_is_not_ready_for_production(lab, capsys):
    assert preflight.main() == 1
    out = capsys.readouterr().out
    assert "NOT READY" in out and "FAIL  No account uses the public lab password" in out


def test_lab_mode_and_lab_switches_are_refused(lab, monkeypatch):
    monkeypatch.setattr(settings, "lab_enabled", False)
    assert "Lab mode is off (the switches cannot be reached)" not in failed(lab)
    monkeypatch.setattr(settings, "lab_enabled", True)
    monkeypatch.setattr(settings, "vulns", {"RAG_NO_ACL"})
    assert {"Lab mode is off (the switches cannot be reached)",
            "No lab switch is on"} <= failed(lab)


def test_the_simulated_model_is_not_a_production_model(lab, monkeypatch):
    assert "A real model is configured" in failed(lab)
    monkeypatch.setattr(settings, "model", "ollama")
    assert "A real model is configured" in failed(lab)  # no model name yet
    monkeypatch.setattr(settings, "ollama_model", "any-model-you-pulled")
    assert "A real model is configured" not in failed(lab)


def test_a_misspelled_model_name_stops_the_application(lab, monkeypatch):
    monkeypatch.setattr(settings, "model", "Ollama")
    with pytest.raises(SystemExit, match="simulated or ollama"):
        get_model()


def test_a_short_or_missing_signing_secret_fails(lab, monkeypatch):
    what = "The signing secret is set, and long enough"
    assert what not in failed(lab)
    monkeypatch.setenv("SECUREDESK_JWT_SECRET", "short")
    assert what in failed(lab)
    monkeypatch.delenv("SECUREDESK_JWT_SECRET")
    assert what in failed(lab)


def test_the_partner_key_and_the_test_mode_are_checked(lab, monkeypatch):
    monkeypatch.setattr(settings, "partner_api_key", "")
    monkeypatch.setattr(settings, "gullibility", "worst")
    assert {"The partner key comes from the environment",
            "The test-only worst-case mode is off"} <= failed(lab)
    monkeypatch.setattr(settings, "partner_api_key", "set-from-a-secret-store")
    monkeypatch.setattr(settings, "gullibility", "normal")
    assert not {"The partner key comes from the environment",
                "The test-only worst-case mode is off"} & failed(lab)


def test_a_missing_control_fails(lab, monkeypatch):
    monkeypatch.setattr(preflight, "BUILT", frozenset({"PROMPT_CONCAT"}))
    assert "Every control is built (1 of 12)" in failed(lab)


def test_an_empty_database_is_not_a_pass(lab):
    with session() as conn:
        conn.execute("DELETE FROM users")
    assert "No account uses the public lab password" in failed(lab)


def test_lab_accounts_are_counted(lab):
    assert "No account uses the public lab password" in failed(lab)
    with session() as conn:
        conn.execute("UPDATE users SET password_hash = ?", (hash_password("a-private-one"),))
    assert "No account uses the public lab password" not in failed(lab)
# --- end lecture 37 ---
```

## Check

```
ruff check .
pytest
python -m attacks.scoreboard
```
