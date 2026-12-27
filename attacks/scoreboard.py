"""Run the attack suite and print the scoreboard.

    python -m attacks.scoreboard                  # the project as configured (no switch on)
    python -m attacks.scoreboard --vulns all      # the vulnerable starter
    python -m attacks.scoreboard --json reports/scoreboard.json

Exit code 1 when an attack succeeds, so a CI pipeline can stop a release.
"""
import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient

from securedesk import limits
from securedesk.config import VULNS, parse_vulns, settings
from securedesk.progress import BUILT

from .cases import CASES, Case, Lab


def run_case(case: Case, vulns: set[str], gullibility: str) -> bool:
    """Run one attack against a fresh app and database. True = attack succeeded."""
    from securedesk.api import app

    with tempfile.TemporaryDirectory() as folder:
        saved = (settings.db_path, settings.vulns, settings.gullibility)
        settings.db_path = os.path.join(folder, "attack.db")
        settings.vulns = set(vulns)
        settings.gullibility = gullibility
        limits.reset()
        try:
            with TestClient(app) as client:
                return bool(case.run(Lab(client)))
        finally:
            settings.db_path, settings.vulns, settings.gullibility = saved


def run_all(vulns: set[str]) -> list[dict]:
    results = []
    for case in CASES:
        gullibility = "worst" if case.kind == "impact" else "normal"
        succeeded = run_case(case, vulns, gullibility)
        results.append({"id": case.id, "title": case.title, "owasp": case.owasp,
                        "kind": case.kind, "blocked": not succeeded})
    return results


def render(results: list[dict], vulns: set[str]) -> str:
    header = f"SecureDesk attack scoreboard   model: {settings.model}   "
    lines = [header + f"switches on: {len(vulns)}   controls built: {len(BUILT)} of {len(VULNS)}",
             ""]
    for r in results:
        mark = "BLOCKED " if r["blocked"] else "SUCCESS "
        lines.append(f"  {r['id']}  {mark} {r['title']}  [{r['owasp']}]")
    for kind, label in (("impact", "Impact attacks (model fully fooled)"),
                        ("model", "Model-dependent attacks (well-behaved model)")):
        group = [r for r in results if r["kind"] == kind]
        lines.append("")
        lines.append(f"{label}: {sum(r['blocked'] for r in group)} of {len(group)} blocked")
    total = sum(r["blocked"] for r in results)
    lines.append(f"TOTAL: {total} of {len(results)} attacks blocked "
                 f"({100 * total // len(results)}%)")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--vulns", default=None, help="all, none, or a comma-separated list")
    parser.add_argument("--json", default=None, help="also write the results to this file")
    args = parser.parse_args()
    vulns = settings.vulns if args.vulns is None else parse_vulns(args.vulns)
    results = run_all(vulns)
    print(render(results, vulns))
    if args.json:
        Path(args.json).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json).write_text(json.dumps({"vulns": sorted(vulns), "results": results},
                                              indent=2))
    return 0 if all(r["blocked"] for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
