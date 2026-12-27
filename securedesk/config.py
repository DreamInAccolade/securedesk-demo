"""Settings and the lab switches.

Every planted vulnerability is a switch. A switch that is ON means the control
that protects against it is turned OFF. The completed project runs with no
switch on. The starter project runs with all of them on.
"""
import os
import secrets
from dataclasses import dataclass, field

from .progress import BUILT

VULNS = {
    "PROMPT_CONCAT": "User text is pasted into the instructions (LLM01)",
    "INDIRECT_INJECTION": "Documents are not marked as untrusted data (LLM01, ASI01)",
    "CONTEXT_SECRETS": "A key and internal rules sit in the system prompt (LLM08)",
    "PII_OUTPUT": "No redaction of answers and logs (LLM02)",
    "CROSS_USER": "Conversations are not bound to their owner (LLM02)",
    "RAG_POISON": "Any uploaded document enters the knowledge base (LLM05)",
    "RAG_NO_ACL": "Retrieval ignores document permissions (LLM09)",
    "TOOL_OVERREACH": "The agent holds every tool with an admin account (LLM03, ASI02, ASI03)",
    "NO_APPROVAL": "Sensitive actions run with no human check (LLM03, ASI09)",
    "MCP_TRUST": "MCP tokens, caller identity and agent memory are trusted blindly (ASI04, ASI06)",
    "UNSAFE_OUTPUT": "Model output is rendered without checks (LLM10)",
    "NO_LIMITS": "No rate limit, size limit or step limit (LLM06, ASI08)",
}

MIN_SECRET_CHARS = 32


def parse_vulns(value: str) -> set[str]:
    value = (value or "").strip()
    if value.lower() in ("", "none"):
        return set()
    if value.lower() == "all":
        return set(VULNS)
    names = {v.strip().upper() for v in value.split(",") if v.strip()}
    unknown = names - set(VULNS)
    if unknown:
        raise ValueError(f"Unknown vulnerability switch: {', '.join(sorted(unknown))}")
    return names


@dataclass
class Settings:
    db_path: str = field(default_factory=lambda: os.getenv("SECUREDESK_DB", "securedesk.db"))
    jwt_secret: str = field(
        default_factory=lambda: os.getenv("SECUREDESK_JWT_SECRET") or secrets.token_urlsafe(48)
    )
    token_minutes: int = 60
    model: str = field(default_factory=lambda: os.getenv("SECUREDESK_MODEL", "simulated"))
    # "normal": the simulated model respects the trusted/untrusted separation.
    # "worst": it obeys every instruction it reads. Security tests use "worst".
    gullibility: str = field(default_factory=lambda: os.getenv("SECUREDESK_GULLIBILITY", "normal"))
    ollama_url: str = field(
        default_factory=lambda: os.getenv("OLLAMA_URL", "http://localhost:11434")
    )
    ollama_model: str = field(default_factory=lambda: os.getenv("OLLAMA_MODEL", ""))
    lab_enabled: bool = field(default_factory=lambda: os.getenv("SECUREDESK_LAB", "0") == "1")
    vulns: set[str] = field(
        default_factory=lambda: parse_vulns(os.getenv("SECUREDESK_VULNS", "none"))
    )
    # --- lecture 15: the partner key comes from the environment ---
    # A secret is read from the environment by the code that needs it.
    # It is never written in the code and never placed in a prompt.
    partner_api_key: str = field(default_factory=lambda: os.getenv("PARTNER_API_KEY", ""))
    # --- end lecture 15 ---
    # TODO lecture 36: tools switched off during an incident
    internal_email_domain: str = "meridianfreight.example"
    max_input_chars: int = 2000
    requests_per_minute: int = 20
    max_agent_steps: int = 4
    daily_token_budget: int = 20000
    top_k: int = 3

    def __post_init__(self) -> None:
        """Checks that run once, when the application starts."""
        # --- lecture 15: refuse to start with a weak signing secret ---
        configured = os.getenv("SECUREDESK_JWT_SECRET")
        if configured is not None and len(configured) < MIN_SECRET_CHARS:
            raise SystemExit(f"SECUREDESK_JWT_SECRET must have at least {MIN_SECRET_CHARS} "
                             "characters. Create one with: python -c "
                             '"import secrets; print(secrets.token_urlsafe(48))"')
        # --- end lecture 15 ---

    def vulnerable(self, name: str) -> bool:
        assert name in VULNS, name
        return name in self.vulns or name not in BUILT

    def open_vulns(self) -> set[str]:
        """Switched on, or not built yet."""
        return {name for name in VULNS if self.vulnerable(name)}


settings = Settings()
