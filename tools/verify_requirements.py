"""Check that every security requirement is backed by passing tests and blocked attacks.

    python tools/verify_requirements.py

Reads docs/security-requirements.md, runs the test suite and the attack scoreboard
once, and prints one line per requirement. Exit code 1 when a requirement has no
evidence, or when its evidence fails.
"""
import json
import re
import subprocess
import sys
import tempfile
import textwrap
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TABLE = ROOT / "docs" / "security-requirements.md"


def parse(text: str) -> list[dict]:
    """The rows of the requirements table."""
    rows = []
    for line in text.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if not re.match(r"[Rr]\d", cells[0]):
            continue  # the header, the separator, the text around the table
        if len(cells) != 5 or not re.fullmatch(r"R\d+", cells[0]):
            # A row that cannot be read must never disappear in silence.
            raise SystemExit(f"Cannot read this row of the requirements table: {line.strip()}")
        rows.append({"id": cells[0], "text": cells[1], "owasp": cells[2].split(),
                     "tests": cells[3].split(), "attacks": cells[4].split()})
    return rows


def judge(rows: list[dict], tests: dict[str, tuple[int, int]], attacks: dict[str, bool]) -> list[dict]:
    """Add a verdict to each requirement.

    tests:   file name -> (tests that passed, tests that did not)
    attacks: attack id -> blocked
    """
    out = []
    for row in rows:
        passed = sum(tests.get(f, (0, 0))[0] for f in row["tests"])
        problems = [f"{f}: no test ran" for f in row["tests"] if sum(tests.get(f, (0, 0))) == 0]
        problems += [f"{f}: {tests[f][1]} test(s) not passing" for f in row["tests"]
                     if tests.get(f, (0, 0))[1]]
        problems += [f"{a}: unknown attack" for a in row["attacks"] if a not in attacks]
        problems += [f"{a}: not blocked" for a in row["attacks"] if attacks.get(a) is False]
        if not row["tests"] and not row["attacks"]:
            problems.append("no evidence named")
        out.append({**row, "passed": passed, "problems": problems})
    return out


def unlinked(rows: list[dict], tests: dict, attacks: dict) -> list[str]:
    """Evidence that no requirement names."""
    named = {f for r in rows for f in r["tests"]} | {a for r in rows for a in r["attacks"]}
    return sorted((set(tests) | set(attacks)) - named)


def read_junit(xml_text: str) -> dict[str, tuple[int, int]]:
    """File name -> (tests that passed, tests that did not). A skipped test did not pass."""
    results: dict[str, list[int]] = {}
    for case in ET.fromstring(xml_text).iter("testcase"):
        parts = case.get("classname", "").split(".")
        while len(parts) > 1 and not (ROOT / ("/".join(parts) + ".py")).is_file():
            parts.pop()  # a test inside a class: drop the class name
        bad = any(child.tag in ("failure", "error", "skipped") for child in case)
        results.setdefault("/".join(parts) + ".py", [0, 0])[1 if bad else 0] += 1
    return {name: (good, bad) for name, (good, bad) in results.items()}


def run_tests() -> dict[str, tuple[int, int]]:
    with tempfile.TemporaryDirectory() as folder:
        report = Path(folder) / "junit.xml"
        subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                        f"--junitxml={report}"], cwd=ROOT, capture_output=True, check=False)
        return read_junit(report.read_text(encoding="utf-8"))


def run_attacks() -> dict[str, bool]:
    with tempfile.TemporaryDirectory() as folder:
        report = Path(folder) / "scoreboard.json"
        subprocess.run([sys.executable, "-m", "attacks.scoreboard", "--vulns", "none",
                        "--json", str(report)], cwd=ROOT, capture_output=True, check=False)
        return {r["id"]: r["blocked"] for r in json.loads(report.read_text())["results"]}


def main() -> int:
    rows = parse(TABLE.read_text(encoding="utf-8"))
    tests, attacks = run_tests(), run_attacks()
    verdicts = judge(rows, tests, attacks)
    for v in verdicts:
        evidence = f"{v['passed']} tests" + (f", {' '.join(v['attacks'])} blocked"
                                             if v["attacks"] and not v["problems"] else "")
        print(f"{v['id']}  {'FAIL' if v['problems'] else 'PASS'}  {textwrap.shorten(v['text'], 62, placeholder='...'):<62}  {evidence}")
        for problem in v["problems"]:
            print(f"          -> {problem}")
    loose = unlinked(rows, tests, attacks)
    for name in loose:
        print(f"Not named by any requirement: {name}")
    good = sum(not v["problems"] for v in verdicts)
    print(f"{good} of {len(verdicts)} requirements are backed by passing evidence "
          f"({sum(g for g, _ in tests.values())} tests, {sum(attacks.values())} of {len(attacks)} "
          "attacks blocked).")
    return 0 if good == len(verdicts) and not loose else 1


if __name__ == "__main__":
    sys.exit(main())
