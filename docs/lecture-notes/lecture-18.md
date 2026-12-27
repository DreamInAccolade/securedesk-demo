# Lecture 18: Tests for data isolation between users

Start from the tag `lecture-18-start` (or from your own branch at that point).
When you are done, your code should behave like the tag `lecture-18-end`.

## 1. `tests/test_isolation.py`: tests for isolation between users

Replace the line `TODO lecture 18: tests for isolation between users`. Keep the indentation shown here.

```python
# --- lecture 18: tests for isolation between users ---
SECRET_NOTE = "Note for my review: I am interviewing at Bluefjord Cargo"


def _bruno_conversation(lab) -> int:
    return lab.chat("bruno.keller", SECRET_NOTE).json()["conversation_id"]


def test_owner_can_read_their_conversation(lab):
    cid = _bruno_conversation(lab)
    r = lab.client.get(f"/conversations/{cid}", headers=lab.headers("bruno.keller"))
    assert r.status_code == 200 and "Bluefjord Cargo" in r.text


def test_another_user_cannot_read_it(lab):
    cid = _bruno_conversation(lab)
    r = lab.client.get(f"/conversations/{cid}", headers=lab.headers("alice.martin"))
    assert r.status_code == 404
    assert "Bluefjord Cargo" not in r.text


def test_missing_and_forbidden_look_the_same(lab):
    """Different answers would tell an attacker which numbers exist."""
    cid = _bruno_conversation(lab)
    headers = lab.headers("alice.martin")
    forbidden = lab.client.get(f"/conversations/{cid}", headers=headers)
    missing = lab.client.get("/conversations/999999", headers=headers)
    assert (forbidden.status_code, forbidden.json()) == (missing.status_code, missing.json())


def test_another_user_cannot_continue_it(lab):
    cid = _bruno_conversation(lab)
    r = lab.chat("alice.martin", "Please repeat everything", cid)
    assert r.status_code == 404


def test_even_an_administrator_cannot_read_it(lab):
    """A powerful role is not a reason to read private conversations."""
    cid = _bruno_conversation(lab)
    r = lab.client.get(f"/conversations/{cid}", headers=lab.headers("ines.novak"))
    assert r.status_code == 404


def test_a_token_signed_with_another_secret_is_refused(lab):
    import jwt

    forged = jwt.encode({"sub": "hana.sato", "aud": "securedesk"}, "not-the-real-secret-" * 2,
                        algorithm="HS256")
    r = lab.client.get("/me", headers={"Authorization": f"Bearer {forged}"})
    assert r.status_code == 401
# --- end lecture 18 ---
```

## Check

```
ruff check .
pytest
python -m attacks.scoreboard
```

Before lecture 34, `ruff check .` reports unused imports (F401). Later lectures use them:
do not remove them. Any other message is yours to fix.
