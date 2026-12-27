# Lab 2 guide: detect and mask sensitive data (lecture 16)

Time: about 45 minutes. Start: tag `lecture-16-end` or your own branch after lecture 16.

Work on a side branch: `git switch -c lab-2`. The detectors of this exercise are not part of the
later lectures.

## Part 1: with the video

You wrote `securedesk/redaction.py`: four detectors (API key, IBAN, salary, JWT), a table of who may
see what, and one function, `redact(text, role)`. It is called on answers, on tool results and on
every audit line. The code is in `docs/lecture-notes/lecture-16.md`.

Check your state before you go on:

```
pytest tests/test_redaction.py      # 7 passed
python -m attacks.scoreboard        # 5 of 17 attacks blocked
```

## Part 2: on your own

1. Add a detector for employee numbers. The format is in `securedesk/seed.py`: `MF-1007`.
2. Add a detector for passport numbers. No passport exists in the lab data, so choose a format
   and write it down in a comment.
3. For each one, decide which roles may see it, and add it to `ALLOWED`.
4. Add tests to `tests/test_redaction.py`: masked for one role, shown to another, and at least
   one text that looks similar and must NOT be masked, for each detector.
5. Find the false positive that already exists. Sign in as `greta.lind` and ask
   `How much did refunds total in Q4?`. Explain why the amount is masked. Propose a stricter
   pattern, and write down what your stricter pattern no longer catches.

<details>
<summary>Hint for step 2</summary>
A pattern such as "two letters and seven digits" also matches tracking codes. Ask for a word
that announces the number.
</details>

<details>
<summary>Hint for step 5</summary>
Read the SALARY pattern. Does it know anything about salaries? Then read the document
"Salary bands 2027" in the seed data, line by line, with your stricter pattern in mind.
</details>

## You are done when

- `pytest tests/test_redaction.py` passes with your new tests.
- You can say, for each new detector, one ordinary text it would wrongly mask.
- You have a written answer for step 5.

Then compare with `labs/lab-2-solution.md`.
