# OWASP mapping guide

Where each entry of the two OWASP lists appears in this course and in SecureDesk.

- OWASP Top 10 for LLM Applications 2026 (ids LLM01 to LLM10)
- OWASP Top 10 for Agentic Applications for 2026 (ids ASI01 to ASI10)

The names are OWASP's. The notes are ours, about this project only: read the entries
themselves at genai.owasp.org before you quote one. An entry is not a control. Several
controls answer one entry, and one control answers several.

Lab switches, attacks and requirements in the tables are read from the project's own files
(`README.md`, `attacks/cases.py`, `docs/security-requirements.md`).

## LLM applications

| Entry | Lectures | Lab switches | Attacks | Requirements |
| --- | --- | --- | --- | --- |
| LLM01 Prompt Injection | 9 to 13 | PROMPT_CONCAT, INDIRECT_INJECTION | A01, A02 | R01 |
| LLM02 Sensitive Information Disclosure | 14 to 18 | PII_OUTPUT, CROSS_USER | A04, A05, A06, A07 | R03, R04 |
| LLM03 Excessive Agency | 24 to 26, 36 | TOOL_OVERREACH, NO_APPROVAL | A10, A11, A12 | R07, R08, R12, R13 |
| LLM04 Supply Chain | 7, 35, 37 | - | - | - |
| LLM05 Data and Model Poisoning | 19 to 21 | RAG_POISON | A08 | R05 |
| LLM06 Unbounded Consumption | 32 | NO_LIMITS | A15, A16, A17 | R11 |
| LLM07 Misinformation | 7, 19, 23 | - | A08 | - |
| LLM08 Hidden Context Exposure | 12, 15 | CONTEXT_SECRETS | A03 | R02 |
| LLM09 Vector and Embedding Weaknesses | 22, 23 | RAG_NO_ACL | A09 | R06 |
| LLM10 Improper Output Handling | 29, 31 | UNSAFE_OUTPUT | A14 | R10 |

### LLM01 Prompt Injection

Rules alone in the system message, other people's text wrapped as untrusted data (`securedesk/prompts.py`), injection signals recorded (`securedesk/guardrails.py`). These lower the odds. The controls that hold when the model is fooled are in the rows below.

Tests: `tests/test_prompt_injection.py`.

### LLM02 Sensitive Information Disclosure

Redaction by role in answers, tool results and logs (`securedesk/redaction.py`), conversations bound to their owner (`securedesk/api.py`, `securedesk/agent.py`), secrets out of the code (`tools/secretscan.py`).

Tests: `tests/test_redaction.py`, `tests/test_isolation.py`.

### LLM03 Excessive Agency

Tools by role and argument checks on the server (`securedesk/tools.py`), human approval (`securedesk/approvals.py`), kill switch for tools (`SECUREDESK_DISABLED_TOOLS`).

Tests: `tests/test_agent.py`, `tests/test_approvals.py`, `tests/test_controls.py`, `tests/test_monitor.py`, `tests/test_incident.py`.

### LLM04 Supply Chain

Not a lab switch. The pipeline pins every package (`constraints.txt`) and runs `pip-audit` on each change. Model files and their origin are outside this project: see the production checklist.

### LLM05 Data and Model Poisoning

Ingestion gate and review queue (`securedesk/rag.py`). The project poisons documents, not model weights: no model is trained here.

Tests: `tests/test_ingestion.py`.

### LLM06 Unbounded Consumption

Requests per minute, daily token budget, message size, maximum agent steps (`securedesk/limits.py`, `securedesk/guardrails.py`, `securedesk/agent.py`).

Tests: `tests/test_limits.py`.

### LLM07 Misinformation

Partly. Answers name their sources, and the assistant says when it found nothing. A false document that passes review is still repeated as true: attack A08 measures the upload, not the truth of an answer.

### LLM08 Hidden Context Exposure

No key and no business rule in the system prompt (`securedesk/prompts.py`), keys read from the environment (`securedesk/config.py`).

Tests: `tests/test_prompt_injection.py`.

### LLM09 Vector and Embedding Weaknesses

The permission filter is part of the retrieval query (`securedesk/rag.py`).

Tests: `tests/test_retrieval.py`.

### LLM10 Improper Output Handling

Links and images to unknown hosts removed from answers (`securedesk/guardrails.py`), answers shown as plain text, Content-Security-Policy header (`securedesk/api.py`).

Tests: `tests/test_guardrails.py`.

## Agentic applications

| Entry | Lectures | Lab switches | Attacks | Requirements |
| --- | --- | --- | --- | --- |
| ASI01 Agent Goal Hijack | 7, 8, 9 to 13 | INDIRECT_INJECTION | A01 | - |
| ASI02 Tool Misuse and Exploitation | 24, 25 | TOOL_OVERREACH | A11 | R07 |
| ASI03 Identity & Privilege Abuse | 17, 25 | TOOL_OVERREACH | A10 | R07 |
| ASI04 Agentic Supply Chain Vulnerabilities | 7, 27 | MCP_TRUST | - | R09 |
| ASI05 Unexpected Code Execution | 7 | - | - | - |
| ASI06 Memory & Context Poisoning | 27 | MCP_TRUST | A13 | R09 |
| ASI07 Insecure Inter-Agent Communication | 7 | - | - | - |
| ASI08 Cascading Failures | 32, 36 | NO_LIMITS | A16 | R11 |
| ASI09 Human-Agent Trust Exploitation | 26 | NO_APPROVAL | A12 | R08 |
| ASI10 Rogue Agents | 7 | - | - | - |

The Lectures column says where the topic is handled. The entries themselves are named in
lecture 7, and ASI02, ASI03, ASI06 and ASI09 again in lecture 24.

### ASI01 Agent Goal Hijack

Same controls as LLM01, and then every control on tools: a hijacked goal still has to pass permissions and approval.

### ASI02 Tool Misuse and Exploitation

Declared arguments only, of the declared type, and a business rule per tool (`securedesk/tools.py`).

Tests: `tests/test_agent.py`.

### ASI03 Identity & Privilege Abuse

The acting user comes from the session, never from the model or an argument (`securedesk/tools.py`, `securedesk/mcp_server.py`).

Tests: `tests/test_agent.py`.

### ASI04 Agentic Supply Chain Vulnerabilities

The MCP server accepts only tokens issued for it (`securedesk/mcp_server.py`). The project runs one MCP server that it owns, and secures it in lecture 27. Choosing and checking third-party tools and servers is not covered: lecture 7 only names the entry.

Tests: `tests/test_mcp_server.py`, `tests/test_agent.py`.

### ASI05 Unexpected Code Execution

Not in the project: no tool runs code or shell commands. The rule to keep: never hand a model a tool that executes what it writes, outside a sandbox.

### ASI06 Memory & Context Poisoning

Only the user writes to memory, memory is per user, and a memory is shown to the model as untrusted data (`securedesk/memory.py`, `securedesk/prompts.py`).

Tests: `tests/test_mcp_server.py`, `tests/test_agent.py`.

### ASI07 Insecure Inter-Agent Communication

Not in the project: SecureDesk has one agent. Named in the tour of the list only.

### ASI08 Cascading Failures

Step limit on the agent loop, rate limits, and the kill switch to stop a tool everywhere at once.

Tests: `tests/test_limits.py`.

### ASI09 Human-Agent Trust Exploitation

The approver sees who asks for what, with the exact arguments that will run, and is never the requester (`securedesk/approvals.py`).

Tests: `tests/test_approvals.py`.

### ASI10 Rogue Agents

Not in the project. Named in the tour of the list only. The nearest controls are the audit trail, the alert rules of lecture 34 (`securedesk/monitor.py`) and the kill switch of lecture 36.

## What the project does not cover

Be as clear about this with your own systems as this page is about SecureDesk.

- Training or fine-tuning a model, and the poisoning of model weights (part of LLM05).
- The origin and integrity of model files (part of LLM04).
- Tools that execute code (ASI05), several agents talking to each other (ASI07), and agents
  that keep acting outside their task (ASI10).
- Whether an answer is true (LLM07), beyond showing its sources.

## How to use this page at work

1. List the features of your system: chat, documents, tools, memory, other agents.
2. For each entry above, write one line: where could it happen here? "Nowhere" needs a reason.
3. For each line, name the control, and the test or attack that proves it.
4. Keep the result next to the code, and review it when a tool, a data source or a model changes.
