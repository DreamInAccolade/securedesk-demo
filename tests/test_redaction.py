"""Tests for the detection and masking of sensitive data (Lab 2)."""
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
