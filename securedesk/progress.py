"""Which controls exist in this version of the code.

On the `main` branch every control is built. On the `starter` branch this set
is empty, and each lecture that finishes a control adds its name here. A control
that is not built behaves exactly like its lab switch being on.
"""

BUILT = frozenset({
    "PROMPT_CONCAT",
    "INDIRECT_INJECTION",
    "CONTEXT_SECRETS",
    "PII_OUTPUT",
    "CROSS_USER",
    "RAG_POISON",
    "RAG_NO_ACL",
    "TOOL_OVERREACH",
    "NO_APPROVAL",
    "MCP_TRUST",
    "UNSAFE_OUTPUT",
    "NO_LIMITS",
})
