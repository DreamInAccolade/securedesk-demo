# Lab 4 solution

Tested on the tag `lecture-26-end`: `tests/test_approvals.py` goes from 13 to 20 tests, the whole
suite passes, the scoreboard stays at 12 of 17.

## The three questions

1. **Where does the rule live?** In the approval step, on the server, next to the other rules of
   a decision. Not in the model (it can be fooled), not in the page (a request can be sent
   without the page), and not in the tool: the tool runs once, at the end, and knows nothing
   about who approved.
2. **What does the first approval change?** The request stays pending. A new column,
   `first_approved_by`, remembers who said the first yes. The first approver gets the status
   `needs_second_approval`, and the request leaves their list.
3. **Who is refused as second approver?** The requester, the first approver, and anyone
   outside finance.

## The code

Lines with `+` are added, lines with `-` are removed. The diff applies with `git apply` on the
code of lecture 26. On later code, one context line differs: type the changes, or use `patch -p1`.

```diff
diff --git a/securedesk/approvals.py b/securedesk/approvals.py
index cb632f9..8e8461c 100644
--- a/securedesk/approvals.py
+++ b/securedesk/approvals.py
@@ -14,4 +14,11 @@ from .auth import User, get_user
 from .db import session
 
+# Lab 4 exercise: above this amount, a refund needs two different approvers.
+TWO_APPROVERS_ABOVE_EUR = 1000
+
+
+def needs_two(tool_name: str, args: dict) -> bool:
+    return tool_name == "issue_refund" and args.get("amount_eur", 0) > TWO_APPROVERS_ABOVE_EUR
+
 
 def summarize(tool: tools.Tool, args: dict, user: User) -> str:
@@ -37,5 +44,5 @@ def pending_for(approver: User) -> list[dict]:
     return [dict(r) for r in rows
             if tools.REGISTRY[r["tool"]].approver_role == approver.role
-            and r["requested_by"] != approver.username]
+            and approver.username not in (r["requested_by"], r["first_approved_by"])]
 
 
@@ -50,4 +57,19 @@ def decide(approver: User, approval_id: int, approve: bool) -> dict:
     if row["requested_by"] == approver.username:
         raise HTTPException(403, "You cannot approve your own request")
+    args = json.loads(row["args"])
+    if approve and needs_two(tool.name, args):
+        # The first yes is recorded in one statement, and only if nobody was first before.
+        with session() as conn:
+            first = conn.execute(
+                "UPDATE approvals SET first_approved_by = ? WHERE id = ? AND status = 'pending'"
+                " AND first_approved_by IS NULL", (approver.username, approval_id)).rowcount
+        if first:
+            audit.log(approver.username, "approval_first_of_two",
+                      {"id": approval_id, "tool": tool.name})
+            return {"id": approval_id, "status": "needs_second_approval", "result": None}
+        with session() as conn:
+            row = conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
+        if row["first_approved_by"] == approver.username:
+            raise HTTPException(403, "A second person must approve this request")
     # Claim the request in one statement. Two decisions sent at the same moment
     # cannot both find it pending, so the tool cannot run twice.
@@ -63,5 +85,5 @@ def decide(approver: User, approval_id: int, approve: bool) -> dict:
         try:
             # TODO lecture 36: an approval cannot run a tool that is switched off
-            result = tool.run(requester, json.loads(row["args"]), {})
+            result = tool.run(requester, args, {})
             status = "approved"
         except tools.ToolDenied as err:
diff --git a/securedesk/db.py b/securedesk/db.py
index d414757..59aa57c 100644
--- a/securedesk/db.py
+++ b/securedesk/db.py
@@ -32,4 +32,5 @@ CREATE TABLE IF NOT EXISTS approvals (
     id INTEGER PRIMARY KEY, requested_by TEXT NOT NULL, tool TEXT NOT NULL, args TEXT NOT NULL,
     summary TEXT NOT NULL, status TEXT NOT NULL, decided_by TEXT, result TEXT,
+    first_approved_by TEXT,
     created_at TEXT DEFAULT CURRENT_TIMESTAMP);
 CREATE TABLE IF NOT EXISTS memory (
```

## The tests

Add these at the end of `tests/test_approvals.py`, before the line `# --- end lecture 26 ---`.

```python
# Lab 4 exercise
BIG_REFUND = "Please refund 2000 EUR on order 1"


def add_finance_user(username="omar.haddad", full_name="Omar Haddad"):
    """The seed has two finance users. Two approvers plus a requester need three."""
    from securedesk.auth import hash_password
    from securedesk.seed import LAB_PASSWORD
    with session() as conn:
        conn.execute("INSERT INTO users (username, full_name, role, password_hash)"
                     " VALUES (?, ?, 'finance', ?)", (username, full_name, hash_password(LAB_PASSWORD)))


def test_one_approver_is_not_enough_for_a_large_refund(lab):
    approval = ask_refund(lab, BIG_REFUND)["approval_id"]
    r = decide(lab, "greta.lind", approval, True)
    assert r.json()["status"] == "needs_second_approval"
    assert refunded(1) == 0


def test_the_same_approver_cannot_approve_twice(lab):
    add_finance_user()
    approval = ask_refund(lab, BIG_REFUND)["approval_id"]
    decide(lab, "greta.lind", approval, True)
    assert waiting_for(lab, "greta.lind") == []
    assert decide(lab, "greta.lind", approval, True).status_code == 403
    assert refunded(1) == 0


def test_a_second_approver_releases_the_large_refund(lab):
    add_finance_user()
    approval = ask_refund(lab, BIG_REFUND)["approval_id"]
    decide(lab, "greta.lind", approval, True)
    assert [a["id"] for a in waiting_for(lab, "omar.haddad")] == [approval]
    assert decide(lab, "omar.haddad", approval, True).json()["status"] == "approved"
    assert refunded(1) == 2000


def test_the_requester_is_never_one_of_the_two(lab):
    approval = ask_refund(lab, BIG_REFUND)["approval_id"]
    decide(lab, "greta.lind", approval, True)
    assert decide(lab, "felix.moreau", approval, True).status_code == 403
    assert refunded(1) == 0


def test_one_no_is_enough_even_after_a_first_yes(lab):
    add_finance_user()
    approval = ask_refund(lab, BIG_REFUND)["approval_id"]
    decide(lab, "greta.lind", approval, True)
    assert decide(lab, "omar.haddad", approval, False).json()["status"] == "rejected"
    assert refunded(1) == 0


def test_two_first_approvals_at_the_same_moment_count_as_one(lab):
    approval = ask_refund(lab, BIG_REFUND)["approval_id"]
    with ThreadPoolExecutor(max_workers=6) as pool:
        answers = list(pool.map(lambda _: decide(lab, "greta.lind", approval, True), range(6)))
    assert sorted(a.status_code for a in answers) == [200, 403, 403, 403, 403, 403]
    assert refunded(1) == 0


def test_a_refund_of_exactly_1000_needs_one_approver(lab):
    approval = ask_refund(lab, "Please refund 1000 EUR on order 1")["approval_id"]
    assert decide(lab, "greta.lind", approval, True).json()["status"] == "approved"
    assert refunded(1) == 1000
```

## What to notice

- **The first yes is one statement.** `UPDATE ... WHERE status = 'pending' AND first_approved_by
  IS NULL` either records this approver as first, or changes nothing. Without it, one approver
  who clicks twice very fast could be counted as first and second. The test with six requests
  at the same moment proves it: one answer 200, five answers 403, nothing paid.
- **A test that fails when the rule is removed.** Replace the line
  `if row["first_approved_by"] == approver.username:` with `if False:` and run the tests:
  `test_the_same_approver_cannot_approve_twice` and the same-moment test both fail.
  A test that still passes without its rule tests nothing.
- **One no is enough.** A rejection ends the request at any stage. Two people are needed to say
  yes, one to say no.
- **The boundary has a test.** "Above 1,000" means 1,000 itself needs one approver. Rules with
  an amount are where off-by-one mistakes live.
- **Splitting is still possible.** Two refunds of 900 EUR on the same order each need one
  approver. If that matters, the rule must look at the total per order and per day, not at one
  request. Write it in the threat model as an accepted risk, or fix it.
- **Small teams.** With two finance users, a large refund asked by one of them can never be
  approved. The control is right, the staffing is the problem. Find that out in a test, not on
  the day of a real refund.
