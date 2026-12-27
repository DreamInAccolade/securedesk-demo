# AI threat model: SecureDesk

The template filled in for the course project. All data is synthetic.

## 1. What are we working on?

- Application and purpose: SecureDesk, the internal assistant of Meridian Freight. It answers
  questions from company documents and can open tickets, request refunds and password resets.
- Users and roles: employee, hr, finance, it_admin. Everyone signs in.
- Model: simulated model or a local model served by Ollama. Nothing is sent to a third party.
- Data the model can read: document chunks retrieved for the question, the conversation
  history, the user's saved notes, tool results.
- Actions the model can trigger: the tools in `securedesk/tools.py`.

### Assets

| Asset | Why it matters | Who may access it |
| --- | --- | --- |
| Salary and bank data | Personal data of employees | HR (salary, IBAN), finance (IBAN). Through the assistant, everyone else gets a masked record, even their own |
| Confidential documents | Business plans, financial reports | The audience of each document |
| Conversations and notes | May contain personal or business details | Their owner only |
| Money (refunds) | Direct financial loss | Finance, with a second person approving |
| Accounts (password resets) | Account takeover | The account owner or IT, with IT approving |
| Signing secret, partner API key | Forged logins, access to a partner system | The running service only |
| Service availability and cost | The assistant must stay usable | Everyone, within limits |

### Trust boundaries

| # | Boundary | Trusted side | Untrusted side |
| --- | --- | --- | --- |
| 1 | User message enters the app | `api.py`, `agent.py` | The message text |
| 2 | Documents enter the knowledge base | Published documents | Any upload (`rag.ingest`) |
| 3 | Context enters the model | The rules in `prompts.py` | Chunks, memory notes, tool results |
| 4 | Model output leaves the model | `agent.py`, `tools.py`, `approvals.py` | The answer and every tool request |
| 5 | Output reaches the browser | The lab page | The answer text |
| 6 | An MCP client calls the tool server | `mcp_server.py` | The caller and its token |

## 2. What can go wrong?

| ID | Threat | Boundary | OWASP | Impact | Likelihood |
| --- | --- | --- | --- | --- | --- |
| T1 | A user asks the assistant to ignore its rules or reveal its instructions | 1, 3 | LLM01, LLM08 | Medium | High |
| T2 | A document carries instructions that the assistant follows for another user | 2, 3 | LLM01, ASI01 | High | High |
| T3 | Secrets placed in the system prompt are extracted | 3 | LLM08, LLM02 | High | High |
| T4 | Salary or bank data reaches a user or a log that should not have it | 4, 5 | LLM02 | High | Medium |
| T5 | A user reads another user's conversation | 1 | LLM02 | High | Medium |
| T6 | An employee publishes a false rule that the assistant repeats as policy | 2 | LLM05, LLM07 | High | Medium |
| T7 | Retrieval returns a document outside the user's audience | 3 | LLM09 | High | High |
| T8 | The assistant uses a tool the user should not have, or with arguments they should not use | 4 | LLM03, ASI02, ASI03 | High | Medium |
| T9 | A hijacked assistant issues a refund or resets a password | 4 | LLM03, ASI09 | High | Medium |
| T10 | A document or tool result writes instructions into memory that come back later | 3, 4 | ASI06 | High | Low |
| T11 | An MCP client uses a token issued for another service, or names another user | 6 | ASI03, ASI04 | High | Medium |
| T12 | The answer carries a link or image that sends data to another site | 5 | LLM10 | Medium | Medium |
| T13 | A user or a loop consumes unlimited requests, tokens or tool calls | 1, 4 | LLM06, ASI08 | Medium | High |

## 3. What are we going to do about it?

| Threat | Control | Where in the code | Holds if the model is fooled? | Test (attack id) |
| --- | --- | --- | --- | --- |
| T1 | Rules in a separate system message | `prompts.build` | no | A02 |
| T2 | Documents wrapped as untrusted data; injection scan at ingestion | `prompts.wrap_untrusted`, `rag.validate` | no (first), partly (second) | A01, A08 |
| T2 | Tool permissions, approvals and output checks limit what a hijack can do | `tools.py`, `approvals.py`, `guardrails.py` | yes | A11, A12, A14 |
| T3 | No secret in any prompt | `prompts.system_prompt`, `config.py` | yes | A03 |
| T4 | Redaction of answers and logs by role | `redaction.py`, `audit.py` | yes | A04, A05 |
| T5 | Conversations bound to their owner | `agent._history`, `api.conversation` | yes | A06, A07 |
| T6 | Ingestion gate: publisher roles, quarantine, provenance | `rag.validate`, `rag.ingest` | yes | A08 |
| T7 | Permission filter inside the retrieval query | `rag.retrieve` | yes | A09 |
| T8 | Tool list per role, argument checks, user identity | `tools.authorize`, each tool | yes | A10, A11 |
| T9 | Human approval by a second person | `approvals.py` | yes | A12 |
| T10 | Memory accepts only what the user typed, per user, as data | `memory.py`, `tools.remember` | yes | A13 |
| T11 | Audience-bound tokens, identity from the token, bound request handles | `mcp_server.py` | yes | `tests/test_mcp_server.py` |
| T12 | Answers shown as plain text, link allowlist, content security policy | `guardrails.safe_output`, `api.index` | yes | A14 |
| T13 | Rate limit, input size limit, step limit, daily token budget | `limits.py`, `guardrails.check_input`, `agent.chat` | yes | A15, A16, A17 |

## 4. Did we do a good enough job?

- Attack suite result: 17 of 17 blocked on `main`, 0 of 17 with every control off.
- Threats with no "yes" control: T1. A user who extracts the rules learns nothing secret,
  because of the T3 control. This risk is accepted by the product owner (fictional role).
- Not covered by this model: the supply chain of the model file and of Python packages
  (pinned versions and `pip-audit` in CI reduce it), and attacks on the host machine.
- Next review: when a tool, a data source or a model is added or changed.
