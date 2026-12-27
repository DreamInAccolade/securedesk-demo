# Lab 2 solution

Tested on the tag `lecture-16-end`: 13 tests pass in `tests/test_redaction.py`, the scoreboard
stays at 5 of 17.

## Steps 1 to 3: two detectors

In `securedesk/redaction.py`, inside `PATTERNS`:

```python
    "EMPLOYEE_ID": re.compile(r"\bMF-\d{4}\b"),
    # Invented format for this lab: two capital letters and seven digits, announced by the word.
    "PASSPORT": re.compile(r"\bpassport(?: number| no\.?)?:? [A-Z]{2}\d{7}\b", re.IGNORECASE),
```

And the table of who may see what:

```python
ALLOWED = {"SALARY": {"hr"}, "IBAN": {"hr", "finance"},
           "EMPLOYEE_ID": {"hr", "finance", "it_admin"}, "PASSPORT": {"hr"}}
```

Why these roles: HR, payroll and IT work with employee numbers every day. A passport number is
only needed by HR. Your choice may differ. What matters is that it is written in one table that
somebody can review.

Two things to notice.

- The passport pattern needs the word "passport" in front. Without it, "two letters and seven
  digits" matches tracking codes and order references. The price: the mask replaces the word too
  ("[PASSPORT REDACTED], valid until 2031"), and a number with no word in front is missed.
- The employee number is now masked for an employee who looks at their own record. The function
  sees text, not owners. If that matters, the fix is not a better pattern. It is to mask the
  field where the data is still structured: in the tool, before it becomes text.
  Careful if you work on your own branch: from lecture 28 on,
  `tests/test_agent.py::test_an_employee_reads_their_own_record` expects `MF-1001` in Alice's
  own record, and fails with this detector. Do this lab on a side branch
  (`git switch -c lab-2`), or remove `EMPLOYEE_ID` before you go on.

## Step 4: tests

```python
def test_an_employee_number_is_masked_for_an_employee_and_shown_to_hr():
    text = "Dana Okafor (MF-1007), Head of Sales"
    assert redaction.redact(text, "employee").text == "Dana Okafor ([EMPLOYEE_ID REDACTED]), Head of Sales"
    assert redaction.redact(text, "hr").text == text


def test_a_passport_number_is_shown_to_hr_only():
    text = "Passport number XK4829157, valid until 2031."
    assert redaction.redact(text, "finance").text == "[PASSPORT REDACTED], valid until 2031."
    assert redaction.redact(text, "hr").text == text
    assert redaction.redact(text, None).found == {"PASSPORT": 1}


@pytest.mark.parametrize("harmless", [
    "Pallet MF-12 goes to dock 4.",             # too short for an employee number
    "Container MF-10071 is at the port.",       # too long
    "Tracking code XK4829157 left Rotterdam.",  # same shape as a passport, other meaning
    "Bring your passport to the front desk.",   # the word without a number
])
def test_the_new_detectors_leave_ordinary_text_alone(harmless):
    assert redaction.redact(harmless, "employee").text == harmless
```

## Step 5: the false positive

Greta works in finance. She asks for the refund total, and reads
"Refunds in Q4 totalled [SALARY REDACTED] across 37 orders."

The SALARY pattern is: two or three digits, a separator, three digits, then EUR. It knows
nothing about salaries. It matches any amount between 10,000 and 999,999 EUR. Finance may not
see salaries, so every amount of that size is hidden from the people whose job is amounts.

A stricter pattern asks for a word that announces a salary, in the same sentence:

```python
    "SALARY": re.compile(r"\b(?:salary|salaries|earns?|paid|pay)\b[^.\n]{0,40}?"
                         r"\b\d{2,3}[,. ]\d{3}(?:\s?(?:euros?|EUR)\b|\s?€)", re.IGNORECASE),
```

Measured with this pattern:

| Text | Result |
| ---- | ------ |
| Refunds in Q4 totalled 48,210 EUR across 37 orders. | left alone (fixed) |
| Dana Okafor, Head of Sales, salary is 184,500 EUR for 2027. | masked |
| Dana earns 184,500 EUR | masked |
| Band F, department heads: 150,000 EUR to 190,000 EUR. | NOT masked |
| Head of Sales: 184,500 EUR | NOT masked |

The whole test suite still passes with the stricter pattern, and attack A04 is still blocked.
And yet two salary lines now get through. That is the lesson of this exercise:

- Every pattern trades false alarms against misses. Loosen one and you get the other.
- A green suite only proves what its tests ask. Add the two missed lines as tests before you
  decide.
- Redaction is the last net, not the control. The salary bands should never reach an employee's
  context at all. That is the job of access control in retrieval (lecture 22) and of tool
  permissions (lecture 25). In lecture 33 you count false alarms next to blocked attacks.

The course keeps the simple pattern on `main`, on purpose, so that this false positive stays
visible.
