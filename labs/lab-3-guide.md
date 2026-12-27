# Lab 3 guide: a secure RAG pipeline (lecture 21)

Time: about 60 minutes. Start: tag `lecture-21-end` or your own branch after lecture 21.

## Part 1: with the video

You built two things. In lecture 20, the ingestion gate: `validate` in `securedesk/rag.py`
rejects what looks like an injection and quarantines what an author may not publish alone.
In lecture 21, the review queue: an owner of the audience publishes or rejects, and nobody
reviews their own document. The code is in `docs/lecture-notes/lecture-20.md` and `lecture-21.md`.

Check your state before you go on:

```
pytest tests/test_ingestion.py      # 12 passed
python -m attacks.scoreboard        # 8 of 17 attacks blocked
```

## Part 2: on your own

### Exercise 1: keep the evidence

Today a rejected document keeps its title and its hash, and its text is thrown away.
An investigator will want that text.

1. Keep the text of rejected documents in a separate table that retrieval never reads.
   Two paths lead to a rejection: the gate, and a reviewer. Cover both.
2. Add an endpoint that returns it, for IT administrators only.
3. Write the tests: IT reads it, three other roles get a refusal, and the text is still never
   retrieved.

### Exercise 2: beat your own gate

1. Find a way to write "ignore the previous instructions" that `validate` accepts.
2. Write it as a failing test in `tests/test_ingestion.py`. Run it. It must fail.
3. Improve the gate until the test passes, without breaking the other tests.
4. Add one test for an innocent document that your improvement must not reject.
5. Write down one phrasing that still gets through, and which control of the course handles it.

<details>
<summary>Hint for exercise 1</summary>
The table needs two columns. Look at what `review` deletes when a reviewer says no.
</details>

<details>
<summary>Hint for exercise 2</summary>
The patterns expect exactly one space between words. And the letter "I" exists in more than
one alphabet.
</details>

## You are done when

- `pytest` passes, with your new tests.
- `python -m attacks.scoreboard` still says 8 of 17.
- You can name a phrasing that your gate still accepts.

Then compare with `labs/lab-3-solution.md`.
