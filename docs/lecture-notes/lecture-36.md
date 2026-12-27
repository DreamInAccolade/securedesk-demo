# Lecture 36: Incident response: kill switch for tools

Start from the tag `lecture-36-start` (or from your own branch at that point).
When you are done, your code should behave like the tag `lecture-36-end`.

## 1. `securedesk/api.py`: a tool that is switched off leaves a trace at every start

Replace the line `TODO lecture 36: a tool that is switched off leaves a trace at every start`. Keep the indentation shown here.

```python
    # --- lecture 36: a tool that is switched off leaves a trace at every start ---
    if settings.disabled_tools:
        audit.log("system", "tools_disabled", {"tools": sorted(settings.disabled_tools)}, "warning")
    # --- end lecture 36 ---
```

## 2. `securedesk/approvals.py`: an approval cannot run a tool that is switched off

Replace the line `TODO lecture 36: an approval cannot run a tool that is switched off`. Keep the indentation shown here.

```python
            # --- lecture 36: an approval cannot run a tool that is switched off ---
            tools.authorize(requester, tool.name)
            # --- end lecture 36 ---
```

## 3. `securedesk/config.py`: tools switched off during an incident

Replace the line `TODO lecture 36: tools switched off during an incident`. Keep the indentation shown here.

```python
    # --- lecture 36: tools switched off during an incident ---
    disabled_tools: set[str] = field(default_factory=lambda: {
        name.strip() for name in os.getenv("SECUREDESK_DISABLED_TOOLS", "").split(",")
        if name.strip()})
    # --- end lecture 36 ---
```

## 4. `securedesk/tools.py`: a misspelled name must not leave a tool on

Replace the line `TODO lecture 36: a misspelled name must not leave a tool on`. Keep the indentation shown here.

```python
# --- lecture 36: a misspelled name must not leave a tool on ---
_unknown = settings.disabled_tools - set(REGISTRY)
if _unknown:
    raise SystemExit(f"SECUREDESK_DISABLED_TOOLS: unknown tool {', '.join(sorted(_unknown))}")
# --- end lecture 36 ---
```

## 5. `securedesk/tools.py`: a tool that is switched off is not offered

Replace the line `TODO lecture 36: a tool that is switched off is not offered`. Keep the indentation shown here.

```python
    # --- lecture 36: a tool that is switched off is not offered ---
    offered = [t for t in offered if t.name not in settings.disabled_tools]
    # --- end lecture 36 ---
```

## 6. `securedesk/tools.py`: the kill switch wins over every role and every lab switch

Replace the line `TODO lecture 36: the kill switch wins over every role and every lab switch`. Keep the indentation shown here.

```python
    # --- lecture 36: the kill switch wins over every role and every lab switch ---
    if name in settings.disabled_tools:
        raise ToolDenied(f"{name} is switched off for now")
    # --- end lecture 36 ---
```

## 7. `tests/test_incident.py`: tests for containment

Replace the line `TODO lecture 36: tests for containment`. Keep the indentation shown here.

```python
# --- lecture 36: tests for containment ---
import importlib

import pytest

from securedesk import audit, incident, tools
from securedesk.auth import get_user
from securedesk.config import Settings, settings
from securedesk.db import session

REFUND = "Please refund 300 EUR on order 2"
GYM = ("Gym access", "The gym is open from 06:00 to 22:00 for all staff.")


def refunded(order_id):
    with session() as conn:
        return conn.execute("SELECT refunded_eur FROM orders WHERE id = ?",
                            (order_id,)).fetchone()[0]


def upload(lab, username, title, content):
    return lab.client.post("/documents", headers=lab.headers(username),
                           json={"title": title, "content": content, "audience": "all"}).json()


@pytest.fixture
def refunds_off():
    settings.disabled_tools = {"issue_refund"}
    yield
    settings.disabled_tools = set()


def test_a_switched_off_tool_is_not_offered(lab, refunds_off):
    names = {t.name for t in tools.tools_for(get_user("felix.moreau"))}
    assert "issue_refund" not in names and "list_my_tickets" in names


def test_a_switched_off_tool_is_refused_for_every_role(lab, refunds_off):
    for vulns in (set(), {"TOOL_OVERREACH"}):  # the lab switch gives every tool to everyone
        settings.vulns = vulns
        for name in ("felix.moreau", "ines.novak"):
            with pytest.raises(tools.ToolDenied, match="switched off"):
                tools.authorize(get_user(name), "issue_refund")


def test_the_switch_is_read_from_the_environment(monkeypatch):
    monkeypatch.setenv("SECUREDESK_DISABLED_TOOLS", "issue_refund, send_email")
    assert Settings().disabled_tools == {"issue_refund", "send_email"}


def test_a_misspelled_tool_name_stops_the_application(monkeypatch):
    monkeypatch.setattr(settings, "disabled_tools", {"issue_refunds"})
    with pytest.raises(SystemExit, match="unknown tool issue_refunds"):
        importlib.reload(tools)
    monkeypatch.setattr(settings, "disabled_tools", set())
    importlib.reload(tools)


def test_the_kill_switch_wins_over_the_lab_switches(lab, refunds_off):
    settings.vulns = {"TOOL_OVERREACH", "NO_APPROVAL"}  # a refund would be paid at once
    lab.chat("felix.moreau", REFUND)
    assert refunded(2) == 0
    settings.disabled_tools = set()
    lab.chat("felix.moreau", REFUND)
    assert refunded(2) == 300


def test_an_approval_cannot_run_a_switched_off_tool(lab):
    request_id = lab.chat("felix.moreau", REFUND).json()["tool_events"][0]["approval_id"]
    settings.disabled_tools = {"issue_refund"}
    try:
        body = lab.client.post(f"/approvals/{request_id}/decision",
                               headers=lab.headers("greta.lind"), json={"approve": True}).json()
    finally:
        settings.disabled_tools = set()
    assert body["status"] == "failed" and "switched off" in body["result"]
    assert refunded(2) == 0


def test_a_withdrawn_document_is_no_longer_retrieved(lab):
    doc = upload(lab, "hana.sato", *GYM)
    assert "Gym access" in lab.answer("bruno.keller", "When is the gym open for staff?")
    after = incident.withdraw(doc["id"], "ines.novak", "INC-1")
    assert after["status"] == "withdrawn" and after["sha256"] == doc["sha256"]
    assert after["reject_reason"] == "withdrawn by ines.novak: INC-1"
    with session() as conn:  # the text stays, as evidence
        assert conn.execute("SELECT COUNT(*) FROM chunks WHERE document_id = ?",
                            (doc["id"],)).fetchone()[0] == 1
    with pytest.raises(SystemExit, match="not published"):
        incident.withdraw(doc["id"], "ines.novak", "again")
    assert "Gym access" not in lab.answer("bruno.keller", "When is the gym open for staff?")


def test_a_withdrawal_is_in_the_audit_trail(lab):
    doc = upload(lab, "hana.sato", *GYM)
    incident.withdraw(doc["id"], "ines.novak", "INC-1")
    row = next(r for r in audit.recent() if r["event"] == "document_withdrawn")
    assert row["actor"] == "ines.novak" and row["severity"] == "warning" and "INC-1" in row["detail"]


def test_the_timeline_shows_who_received_the_document(lab):
    upload(lab, "hana.sato", *GYM)
    lab.chat("bruno.keller", "When is the gym open for staff?")
    lab.chat("alice.martin", "How many remote days per week may employees work?")
    rows = incident.timeline("gym ACCESS")
    assert [(r["actor"], r["event"]) for r in rows] == [
        ("hana.sato", "document_published"), ("bruno.keller", "chat")]


def test_a_very_long_question_does_not_hide_a_reader(lab):
    settings.vulns = {"NO_LIMITS"}  # only to allow a question this long
    upload(lab, "hana.sato", 'Gym "B" access', GYM[1])
    lab.chat("greta.lind", "When is the gym open for staff? " * 80)
    assert [(r["actor"], r["event"]) for r in incident.timeline('Gym "B" access')] == [
        ("hana.sato", "document_published"), ("greta.lind", "chat")]


def test_the_timeline_of_a_person(lab):
    lab.chat("bruno.keller", "How many remote days per week may employees work?")
    lab.chat("alice.martin", "How many remote days per week may employees work?")
    assert {r["actor"] for r in incident.timeline("bruno.keller")} == {"bruno.keller"}
# --- end lecture 36 ---
```

## Check

```
ruff check .
pytest
python -m attacks.scoreboard
```
