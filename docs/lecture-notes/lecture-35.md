# Lecture 35: Security pipeline for GitHub Actions

Start from the tag `lecture-35-start` (or from your own branch at that point).
When you are done, your code should behave like the tag `lecture-35-end`.

## 1. `.github/workflows/security.yml`: the whole file is new

Create this file.

```yaml
name: security

on:
  push:
    branches: [main]
  pull_request:

# The pipeline only reads the code. It cannot push, comment or publish.
permissions:
  contents: read

jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    env:
      # Only used to sign test tokens inside this job. Not a real secret.
      SECUREDESK_JWT_SECRET: ci-only-secret-not-used-anywhere-else-0123456789
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-python@v7
        with:
          python-version: "3.14"
          cache: pip
      - run: pip install -e ".[dev]" -c constraints.txt
      - name: Lint
        run: ruff check .
      - name: Tests
        run: pytest --junitxml=reports/junit.xml
      - name: Secret scan
        run: python tools/secretscan.py
      - name: Attack scoreboard (the release gate)
        run: python -m attacks.scoreboard --json reports/scoreboard.json
      - name: Known vulnerabilities in dependencies
        run: pip-audit
      - uses: actions/upload-artifact@v7
        if: always()
        with:
          name: security-reports
          path: reports/
```

## Check

```
ruff check .
pytest
python -m attacks.scoreboard
```
