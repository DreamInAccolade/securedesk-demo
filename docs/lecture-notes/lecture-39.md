# Lecture 39: Tests for the requirements check

Start from the tag `lecture-39-start` (or from your own branch at that point).
When you are done, your code should behave like the tag `lecture-39-end`.

## 1. `tests/test_requirements.py`: tests for the requirements check

Replace the line `TODO lecture 39: tests for the requirements check`. Keep the indentation shown here.

```python
# --- lecture 39: tests for the requirements check ---
import importlib.util
from pathlib import Path

import pytest

from attacks.cases import CASES

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("verify_requirements",
                                              ROOT / "tools" / "verify_requirements.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)

ROWS = verify.parse(verify.TABLE.read_text(encoding="utf-8"))
ALL_BLOCKED = {case.id: True for case in CASES}
ALL_PASS = {f"tests/{p.name}": (3, 0) for p in (ROOT / "tests").glob("test_*.py")}


def test_the_requirements_are_numbered_in_order_each_with_tests():
    assert [r["id"] for r in ROWS] == [f"R{n:02d}" for n in range(1, len(ROWS) + 1)]
    assert len(ROWS) >= 15 and all(r["tests"] for r in ROWS)


@pytest.mark.parametrize("row", [
    "| R16 | A wish | LLM01 | tests/test_x.py | A01 | one cell too many |",
    "| R16 | A wish with a | in it | LLM01 | | |",
    "| r16 | A wish | LLM01 | | |",
    "| R16 | A wish | LLM01 | |",
])
def test_a_row_that_cannot_be_read_stops_the_check(row):
    with pytest.raises(SystemExit, match="Cannot read this row"):
        verify.parse(verify.TABLE.read_text(encoding="utf-8") + "\n" + row)


def test_evidence_that_no_requirement_names_is_listed():
    tests = {**ALL_PASS, "tests/test_extra.py": (1, 0)}
    attacks = {**ALL_BLOCKED, "A99": True}
    assert verify.unlinked(ROWS, tests, attacks) == ["A99", "tests/test_extra.py"]


def test_an_attack_id_that_does_not_exist_is_not_evidence():
    row = {"id": "R16", "text": "x", "owasp": [], "tests": ["tests/test_limits.py"],
           "attacks": ["A71"]}
    assert verify.judge([row], ALL_PASS, ALL_BLOCKED)[0]["problems"] == ["A71: unknown attack"]


def test_a_skipped_test_did_not_pass_and_a_class_is_counted_with_its_file():
    report = """<testsuite>
      <testcase classname="tests.test_limits" name="a"/>
      <testcase classname="tests.test_limits" name="b"><skipped/></testcase>
      <testcase classname="tests.test_limits" name="c"><failure/></testcase>
      <testcase classname="tests.test_limits.TestGroup" name="d"/>
    </testsuite>"""
    assert verify.read_junit(report) == {"tests/test_limits.py": (2, 2)}


def test_every_attack_and_every_test_file_is_named_by_a_requirement():
    assert verify.unlinked(ROWS, ALL_PASS, ALL_BLOCKED) == []


def test_every_file_and_attack_named_in_the_table_exists():
    for row in ROWS:
        assert all((ROOT / name).is_file() for name in row["tests"]), row["id"]
        assert set(row["attacks"]) <= set(ALL_BLOCKED), row["id"]


def test_all_green_evidence_backs_every_requirement():
    assert all(not v["problems"] for v in verify.judge(ROWS, ALL_PASS, ALL_BLOCKED))


def test_one_failing_test_fails_its_requirement_only():
    tests = {**ALL_PASS, "tests/test_retrieval.py": (9, 1)}
    failed = [v["id"] for v in verify.judge(ROWS, tests, ALL_BLOCKED) if v["problems"]]
    assert failed == ["R06"]


def test_an_attack_that_succeeds_fails_its_requirement():
    attacks = {**ALL_BLOCKED, "A12": False}
    verdicts = {v["id"]: v["problems"] for v in verify.judge(ROWS, ALL_PASS, attacks)}
    assert verdicts["R08"] == ["A12: not blocked"]
    assert sum(bool(p) for p in verdicts.values()) == 1


def test_a_requirement_without_evidence_is_not_backed():
    wish = {"id": "R16", "text": "Answers are always correct", "owasp": [], "tests": [],
            "attacks": []}
    assert verify.judge([wish], ALL_PASS, ALL_BLOCKED)[0]["problems"] == ["no evidence named"]


def test_a_test_file_that_did_not_run_is_not_evidence():
    row = {"id": "R16", "text": "x", "owasp": [], "tests": ["tests/test_missing.py"], "attacks": []}
    assert verify.judge([row], ALL_PASS, ALL_BLOCKED)[0]["problems"] == [
        "tests/test_missing.py: no test ran"]
# --- end lecture 39 ---
```

## Check

```
ruff check .
pytest
python -m attacks.scoreboard
```
