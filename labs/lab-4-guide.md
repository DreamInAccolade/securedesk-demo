# Lab 4 guide: human approval for sensitive actions (lecture 26)

Time: about 60 minutes. Start: tag `lecture-26-end` or your own branch after lecture 26.

## Part 1: with the video

You built `securedesk/approvals.py`. A sensitive tool call becomes a stored request. A person
with the right role, who is not the requester, approves or rejects it. The stored arguments are
the ones that run, once. The code is in `docs/lecture-notes/lecture-26.md`.

Check your state before you go on:

```
pytest tests/test_approvals.py      # 13 passed
python -m attacks.scoreboard        # 12 of 17 attacks blocked
```

Try it by hand once: as `felix.moreau` ask `Please refund 300 EUR on order 2`, then sign in as
`greta.lind`, click Refresh under "Actions waiting for approval", and approve.

## Part 2: on your own

New rule from the finance director: **a refund above 1,000 EUR needs two different approvers.**

Before you write code, answer three questions on paper.

1. Where does the rule live? (The model, the page, the tool, the approval step?)
2. What does the first approval change in the database, and what does the approver see?
3. Who may be the second approver? List everyone who must be refused.

Then build it, with at least these two tests:

- one approver is not enough: after one yes, nothing is paid;
- the same approver cannot approve twice.

Practical notes:

- The lab has two finance users, and the requester is one of them. Your tests need a third.
  Add one in the test itself, with an `INSERT` into `users` (see `securedesk/seed.py` and
  `hash_password` in `securedesk/auth.py`).
- If you add a column to a table, delete `securedesk.db` before you start the app again.
  The tests always create a fresh database.
- Order 1 is worth 6,400 EUR, so `Please refund 2000 EUR on order 1` is a valid large refund.

<details>
<summary>Hint for question 2</summary>
The request stays pending. Something must remember who said the first yes.
</details>

<details>
<summary>Hint: the trap</summary>
Lecture 26 showed two decisions sent at the same moment. What happens here if the first
approver clicks twice, very fast? Write that test too.
</details>

## You are done when

- Your two tests pass, and the 13 tests of the lecture still pass.
- A refund of exactly 1,000 EUR still needs one approver, and you have a test that says so.
- `python -m attacks.scoreboard` still says 12 of 17.

Then compare with `labs/lab-4-solution.md`.
