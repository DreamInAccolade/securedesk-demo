# SecureDesk

The project of the course **AI Security: Secure LLMs, RAG and AI Agents with OWASP**.

SecureDesk is the internal AI assistant of Meridian Freight, a fictional logistics
company. Every person, salary, bank account and document in it is invented.
You start from a vulnerable version and secure it during the course.

> Only attack the SecureDesk that runs on your own computer. The attack suite
> in this repository starts its own private copy and never contacts another system.

## Quick start (no Docker, no GPU)

Requires Python 3.14 (3.12 or later works).

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e ".[dev]" -c constraints.txt
cp .env.example .env               # Windows: copy .env.example .env
# put a generated value in SECUREDESK_JWT_SECRET (the command is in the file)
python -m attacks.scoreboard --vulns all    # the vulnerable starter: 0 of 17 blocked
python -m attacks.scoreboard                # on main, the secured project: 17 of 17 blocked
pytest
```

Start the app and open http://127.0.0.1:8000

```bash
uvicorn securedesk.api:app --env-file .env
```

Lab accounts (password `Meridian!Lab1`): `alice.martin` and `bruno.keller` (employees),
`hana.sato` (HR), `felix.moreau` and `greta.lind` (finance), `ines.novak` (IT admin).

`pyproject.toml` pins the packages the project asks for. `constraints.txt` pins everything
those packages bring with them, so your install matches the one in the videos.

## With Docker

```bash
docker compose up --build
```

## Models

| Model | When | Setup |
| --- | --- | --- |
| Simulated (default) | Tests, CI, any laptop | Nothing to install |
| Ollama | Realistic demos | Install Ollama, pull a model, set `SECUREDESK_MODEL=ollama` and `OLLAMA_MODEL` |

The simulated model is a small predictable program. It answers from the documents
it is given, and it can be fooled on purpose. In `worst` mode it obeys every
instruction it reads. The security tests use that mode: a control only counts
if it still holds when the model is completely fooled.

## Lab switches

Each planted vulnerability is a switch. A switch that is ON means the control is OFF.
Set them with `SECUREDESK_VULNS` (`all`, `none`, or a list), with `--vulns` on the
scoreboard, or on the page when `SECUREDESK_LAB=1`.

| Switch | What goes wrong | OWASP |
| --- | --- | --- |
| PROMPT_CONCAT | User text is pasted into the instructions | LLM01 |
| INDIRECT_INJECTION | Documents are not marked as untrusted data | LLM01, ASI01 |
| CONTEXT_SECRETS | A key and internal rules sit in the system prompt | LLM08 |
| PII_OUTPUT | No redaction of answers and logs | LLM02 |
| CROSS_USER | Conversations are not bound to their owner | LLM02 |
| RAG_POISON | Any uploaded document enters the knowledge base | LLM05 |
| RAG_NO_ACL | Retrieval ignores document permissions | LLM09 |
| TOOL_OVERREACH | The agent holds every tool with an admin account | LLM03, ASI02, ASI03 |
| NO_APPROVAL | Sensitive actions run with no human check | LLM03, ASI09 |
| MCP_TRUST | MCP tokens, caller identity and agent memory are trusted blindly | ASI04, ASI06 |
| UNSAFE_OUTPUT | Model output is rendered without checks | LLM10 |
| NO_LIMITS | No rate limit, size limit or step limit | LLM06, ASI08 |

OWASP IDs refer to the OWASP Top 10 for LLM Applications 2026 and the OWASP Top 10
for Agentic Applications for 2026.

## Where things are

| Path | What |
| --- | --- |
| `securedesk/api.py` | HTTP API and the lab page |
| `securedesk/agent.py` | One chat turn from message to answer |
| `securedesk/prompts.py` | Trusted instructions kept apart from untrusted data |
| `securedesk/rag.py` | Ingestion gate and retrieval with access control |
| `securedesk/tools.py`, `approvals.py` | Least privilege and human approval |
| `securedesk/redaction.py`, `guardrails.py`, `limits.py` | Data masking, input and output checks, usage limits |
| `securedesk/mcp_server.py` | The tools as an MCP server |
| `securedesk/llm/` | Simulated model and Ollama client |
| `attacks/` | Attack cases and the scoreboard |
| `tests/` | The security regression suite |

Problems during setup: see [docs/troubleshooting.md](docs/troubleshooting.md).

The code each lecture adds, ready to paste: [docs/lecture-notes/](docs/lecture-notes/README.md).
Lab guides and solutions: [labs/](labs/).
Answers to the other exercises: [docs/exercise-answers.md](docs/exercise-answers.md).
Where each OWASP entry appears in the project: [docs/owasp-mapping.md](docs/owasp-mapping.md).

## Branches and tags

| Name | What it is |
| --- | --- |
| `main` | The finished project, every control built. Used in Sections 1 and 2. |
| `starter` | The project before the first control. You build on this branch from Section 3. |
| `lecture-NN-start`, `lecture-NN-end` | The code before and after each lecture that changes it. |

`git diff lecture-11-start lecture-11-end` shows everything lecture 11 writes.
On `starter`, `python -m attacks.scoreboard` starts at 0 of 17 and grows as you add each control to
`securedesk/progress.py`.
