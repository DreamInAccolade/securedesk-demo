# Incident runbook for SecureDesk

Written for the person on call. Short on purpose: in an incident nobody reads long documents.
Structure: the incident response functions of NIST SP 800-61 Revision 3 (Detect, Respond, Recover),
then Improve. Preparation is everything you did before today.

Open a log first: a text file with the time of each action and who did it. Write as you go.

## 1. Detect: is it real, and how big?

```
python -m securedesk.monitor --minutes 1440
python -m securedesk.audit --event output_link_removed --last 20
python -m securedesk.incident timeline "<document title or username>"   # part of a title is enough
```

Answer three questions, in writing:

1. What happened? (which event, which document, which tool, which account)
2. Since when? (first event in the timeline)
3. Who received an answer built from it? (the `chat` events in the timeline, their `sources`)

## 2. Respond: contain first, without destroying evidence

| Situation | Action | Command |
| --- | --- | --- |
| A document carries instructions or wrong content | Withdraw it. It stays in the database as evidence. | `python -m securedesk.incident withdraw <id> --by <you> --reason "<incident number>"` |
| A tool is being abused, or you are not sure it is safe | Switch it off for everyone | `SECUREDESK_DISABLED_TOOLS=<tool>` in `.env`, then restart the app and the MCP server (a misspelled name stops the start, on purpose) |
| An account is misused | Disable it at the identity provider, then end its sessions (change the signing secret if you must: everyone signs in again) | |
| A secret was exposed | Replace it at the source. Removing it from the code is not enough. | `python tools/secretscan.py` |
| You cannot tell what is happening | Switch off every sensitive tool, keep read-only answers | `SECUREDESK_DISABLED_TOOLS=issue_refund,reset_password,send_email` |

A withdrawn document can be uploaded again by the same person: deal with the account too.

Do not delete documents, conversations or audit lines. Do not "clean up" before the timeline is saved.

Tell people: the owner of the data, the security team, and the users who received a wrong answer.
If personal data left the company, your privacy officer decides about notifications. Not you, not alone.

Then remove the cause: the upload path, the missing check, the role that was too wide.
Write the attack as a case in `attacks/cases.py` first. See it succeed. Fix. See it blocked.

## 3. Recover

- Check the whole board before anything comes back: `python -m attacks.scoreboard`.
- Switch tools back on one at a time. Watch `python -m securedesk.monitor` after each.
- Reverse what the attack did (refunds, reset links, emails), with the business owner.
- Check that it holds: the alert is quiet, the timeline has no new line.

## 4. Improve

Within a week, one page, no blame:

- Timeline, with times.
- What detected it, and how long after the first event.
- Which control failed, and which control held.
- The new attack case and its test.
- One change to this runbook.

## Contacts

| Role | Name | How to reach |
| --- | --- | --- |
| On call | | |
| Security | | |
| Owner of HR data | | |
| Owner of finance data | | |
| Privacy officer | | |
