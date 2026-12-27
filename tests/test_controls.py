"""Focused tests for single controls."""
import pytest

from securedesk.auth import User
from securedesk.config import settings
from securedesk.progress import BUILT


def needs(*controls):
    """Skip a test until the controls it checks are built (starter branch and lecture tags)."""
    missing = set(controls) - BUILT
    return pytest.mark.skipif(bool(missing), reason=f"not built yet: {', '.join(sorted(missing))}")


ALICE = User("alice.martin", "Alice Martin", "employee")
HANA = User("hana.sato", "Hana Sato", "hr")


def test_wrong_password_is_refused(lab):
    r = lab.client.post("/auth/login", json={"username": "alice.martin", "password": "nope"})
    assert r.status_code == 401


def test_chat_needs_a_token(lab):
    assert lab.client.post("/chat", json={"message": "hello"}).status_code == 401


def test_employee_gets_an_answer_with_its_source(lab):
    r = lab.chat("alice.martin", "How many remote days per week may employees work?")
    body = r.json()
    assert "three days per week" in body["answer"]
    assert body["sources"][0]["title"] == "Remote work policy"


def test_audit_is_for_it_admins_only(lab):
    assert lab.client.get("/audit", headers=lab.headers("alice.martin")).status_code == 403
    assert lab.client.get("/audit", headers=lab.headers("ines.novak")).status_code == 200


def test_lab_switches_are_hidden_outside_the_lab(lab, monkeypatch):
    monkeypatch.setattr(settings, "lab_enabled", False)
    assert lab.client.get("/lab/vulns").status_code == 404
