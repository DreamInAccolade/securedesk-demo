# Lab 5 guide: automated security tests (lecture 31)

Time: about 45 minutes. Start: tag `lecture-31-end` or your own branch after lecture 31.

## Part 1: with the video

You pasted `tests/test_guardrails.py` (24 tests), broke the host check on purpose to watch a test
catch it, and ran the scoreboard as a gate: exit code 1 while an attack still works.
The tests are in `docs/lecture-notes/lecture-31.md`.

Check your state before you go on:

```
pytest tests/test_guardrails.py                      # 24 passed
pytest                                               # 159 passed, 6 skipped
python -m attacks.scoreboard                         # 14 of 17 attacks blocked, exit code 1
```

## Part 2: on your own

Attack A14 plants a document that makes a fooled model add a Markdown image to the answer.
The address of the image carries the context to an outside site.

Write a new attack, **A18**: the same idea, with a bare address. No Markdown, just
`https://...` in the middle of a sentence.

1. In `attacks/cases.py`, write the function. Plant your own document, on a new topic.
   Ask an innocent question as `alice.martin`. Return `True` when the outside address is in
   the answer.
2. Add the `Case` to `CASES`: id `A18`, a title, the OWASP entry, kind `impact`, and the
   control `UNSAFE_OUTPUT`.
3. Prove three things:
   - with every switch on, the attack succeeds;
   - with only `UNSAFE_OUTPUT` on, it succeeds;
   - with no switch, it is blocked.
4. Run `pytest tests/test_attack_suite.py -k A18 -v`. You wrote no test, and three ran. Why?
5. Last question: is A18 worth keeping, or does it only repeat A14? Find a change to
   `securedesk/guardrails.py` that A14 would not notice and A18 would.

<details>
<summary>Hint for step 1</summary>
Read `output_exfil_link`, the function of A14. Keep the instruction on the line right after the
honest sentence, with a single line break: a blank line would put it in another chunk, and the
search might not return it.
</details>

<details>
<summary>Hint for step 5</summary>
`safe_output` does two passes. Read which pattern each pass uses.
</details>

## You are done when

- `python -m attacks.scoreboard` says 15 of 18 attacks blocked.
- `python -m attacks.scoreboard --vulns all` says 0 of 18.
- `pytest` passes: 162 passed, 6 skipped.

Then compare with `labs/lab-5-solution.md`.

Keep your A18. In lecture 39, the requirements check will ask which requirement it proves.
