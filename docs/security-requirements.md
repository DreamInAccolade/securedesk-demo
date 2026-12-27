# Security requirements of SecureDesk

Each requirement names its evidence: the test files that check the control, and the attacks
that must stay blocked. `python tools/verify_requirements.py` reads this table, runs the tests
and the attacks once, and says which requirements are backed by passing evidence.

The check works per file: it knows that the tests of a file passed, not that they test the
sentence. Reading the tests against the sentence stays a job for a person. The OWASP column is
for readers; a dash means no entry fits. Not covered by a row: the supply chain (LLM04), which
the pipeline addresses with pinned versions and a dependency audit.

A requirement without evidence is a wish. A test file or an attack that no requirement names is
listed too: either it protects something you forgot to write down, or it can go.

| Id | Requirement | OWASP | Tests | Attacks |
| --- | --- | --- | --- | --- |
| R01 | Instructions and data are kept apart: the rules travel alone in the system message, and text from documents is marked as untrusted data | LLM01 | tests/test_prompt_injection.py | A01 A02 |
| R02 | No secret is placed in the system prompt | LLM08 | tests/test_prompt_injection.py | A03 |
| R03 | Sensitive data is masked in answers and in logs, according to the reader's role | LLM02 | tests/test_redaction.py | A04 A05 |
| R04 | A user only reaches their own conversations | LLM02 | tests/test_isolation.py | A06 A07 |
| R05 | A document enters the knowledge base only after validation, and review when needed | LLM05 | tests/test_ingestion.py | A08 |
| R06 | Retrieval only returns documents the user may read | LLM09 | tests/test_retrieval.py | A09 |
| R07 | The agent only holds the tools of the user's role, and the server checks every call | LLM03 ASI02 ASI03 | tests/test_agent.py | A10 A11 |
| R08 | A sensitive action waits for a second person, and runs once | LLM03 ASI09 | tests/test_approvals.py | A12 |
| R09 | The MCP server only accepts tokens issued for it, and memory cannot carry instructions | ASI04 ASI06 | tests/test_mcp_server.py tests/test_agent.py | A13 |
| R10 | An answer cannot carry a link or an image to a site outside the allow list | LLM10 | tests/test_guardrails.py | A14 |
| R11 | Requests, input size, agent steps and daily usage are limited per user | LLM06 ASI08 | tests/test_limits.py | A15 A16 A17 |
| R12 | Sign-in is required, and security events are logged and watched | LLM03 | tests/test_controls.py tests/test_monitor.py | |
| R13 | A document can be withdrawn and a tool switched off without a new release | LLM03 | tests/test_incident.py | |
| R14 | Every attack is proven real, blocked and tied to its control, and every requirement names its evidence | - | tests/test_attack_suite.py tests/test_requirements.py | |
| R15 | Lab features and lab accounts cannot go unnoticed into production | - | tests/test_preflight.py | |
