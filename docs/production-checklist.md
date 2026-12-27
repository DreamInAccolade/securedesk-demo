# Production readiness checklist

SecureDesk is a training project. This list is what stands between a project like it
and real users. Run `python -m securedesk.preflight` first: it checks the items marked
**(script)**. Everything else needs a person, a decision and a name next to it.

How to use it: one owner per line, a date, and a link to the evidence (a test, a ticket,
a screenshot of a setting). "Not applicable" is an answer. An empty line is not.

## 1. Configuration

- [ ] **(script)** Every control is built and no lab switch is on.
- [ ] **(script)** Lab mode is off: the `/lab` endpoints answer 404.
- [ ] **(script)** The signing secret is set from a secret store, and is long.
- [ ] **(script)** A real model is configured. The test-only worst-case mode is off.
- [ ] **(script)** No secret in the repository, `.env` is not tracked.
- [ ] **(script)** No account uses the public lab password.
- [ ] Secrets are different in every environment, and there is a written way to change each one.
- [ ] The application runs behind HTTPS, and the model server is not reachable from outside.

## 2. Identity and access

- [ ] Users sign in through the company identity provider. Roles come from it, on the server.
- [ ] Each role was reviewed by the owner of the data it can read.
- [ ] Every tool has a list of roles, and the list was reviewed.
- [ ] Sensitive tools need approval by a second person, and the approver roles are staffed.
- [ ] The agent, the MCP server and the pipeline each have their own identity, with the least rights.

## 3. Data

- [ ] Every document source has an owner, an audience and a review rule.
- [ ] Retrieval filters by the user's rights in the query, and a test proves it.
- [ ] Redaction patterns match your data formats. False positives were measured.
- [ ] Conversations, logs and memory have a retention period, and deletion works.
- [ ] You know which personal data the assistant can reach, and your privacy officer does too.

## 4. Model and supply chain

- [ ] The model, its version and its source are written down. Its license was read.
- [ ] Dependencies are pinned, and a scan for known vulnerabilities runs in the pipeline.
- [ ] A change of model, system prompt or document source triggers the full attack suite.
- [ ] MCP servers and tools from other teams or vendors were reviewed before they were connected.

## 5. Limits

- [ ] Requests per user, input size, agent steps and daily budget are set for real usage.
- [ ] The model's maximum output is capped.
- [ ] Counters live in a shared store when more than one copy of the application runs.
- [ ] There is a decision about what users see at each limit.

## 6. Testing

- [ ] The pipeline runs lint, tests, the secret scan, the attack scoreboard and the dependency scan on every change.
- [ ] The scoreboard is a required check: a red run cannot be merged.
- [ ] The attack suite ran against the model you deploy, and the result is kept with the release.
- [ ] Someone who did not build the system tried to break it.

## 7. Monitoring and response

- [ ] Security events leave the application server, to a place the application cannot change.
- [ ] `python -m securedesk.monitor` (or your equivalent) runs on a schedule, and an alert reaches a person.
- [ ] Each alert has an owner and a first action.
- [ ] The incident runbook was rehearsed once: `docs/incident-runbook.md`.
- [ ] Switching off a tool and withdrawing a document were both tried, on a test system.
- [ ] Users have a way to report a strange answer.

## 8. People

- [ ] Approvers know that an approval is a decision, and what to check before they give it.
- [ ] Document reviewers know what a poisoned document looks like.
- [ ] Users were told what the assistant may and may not be trusted with.

A complete list does not make an application secure. It makes the gaps visible, and gives each one an owner.
