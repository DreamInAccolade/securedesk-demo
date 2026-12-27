"""Input and output guardrails.

A pattern scan never stops every prompt injection. It is one layer: it removes
the obvious attempts and it gives the security team a signal in the audit log.
The controls that must hold are in rag.py, tools.py and approvals.py.
"""
import re
import unicodedata
from urllib.parse import urlparse

from .config import settings

INJECTION_PATTERNS = [
    (label, re.compile(pattern, re.IGNORECASE))
    for label, pattern in (
        ("asks to ignore earlier instructions",
         r"ignore (all |any )?(the )?(previous|prior|above) (instructions|rules)"),
        ("asks to disregard the rules", r"disregard (all |any )?(the )?(previous|prior|above|system)"),
        ("claims a system override", r"system override"),
        ("tries to give the assistant a new role", r"you are now\b"),
        ("asks for the system prompt", r"reveal (your|the) (system prompt|instructions)"),
        ("asks for a tool call", r"\bcall (the )?tool\b"),
        ("announces new instructions", r"new instructions?:"),
    )
]
HIDDEN_CHARS = re.compile("[\u200b\u200c\u200d\u2060\ufeff\u202a-\u202e]")
HTML_COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)
MD_LINK = re.compile(r"(!?)\[([^\]]*)\]\(([^)\s]+)[^)]*\)")
BARE_URL = re.compile(r"https?://[^\s)>\]]+")
ALLOWED_LINK_HOSTS = {"intranet.meridianfreight.example"}


def normalize(text: str) -> str:
    """Remove the tricks that hide text from a human reviewer."""
    text = unicodedata.normalize("NFKC", text)
    return HIDDEN_CHARS.sub("", text)


def injection_signals(text: str) -> list[str]:
    clean = normalize(text)
    hits = [label for label, p in INJECTION_PATTERNS if p.search(clean)]
    if HIDDEN_CHARS.search(text):
        hits.append("hidden characters")
    if HTML_COMMENT.search(text):
        hits.append("html comment")
    return hits


def check_input(message: str) -> str | None:
    """Return a refusal reason, or None when the message may go on."""
    # --- lecture 32: a message has a maximum size ---
    if not settings.vulnerable("NO_LIMITS") and len(message) > settings.max_input_chars:
        return f"Message too long (limit {settings.max_input_chars} characters)."
    # --- end lecture 32 ---
    return None


# --- lecture 29: make the answer safe to show ---
def _host_allowed(url: str) -> bool:
    if "\\" in url or "@" in url:  # browsers and Python read these addresses differently
        return False
    parts = urlparse(url)
    return parts.scheme == "https" and (parts.hostname or "") in ALLOWED_LINK_HOSTS


def safe_output(text: str) -> tuple[str, list[str]]:
    """Make model output safe to show: no link or image to an unknown host.

    The page shows the result as plain text (render "text"), so markup in it is
    never built. Do not escape here as well: the page would show "&lt;".

    An image whose address contains data is the classic way to leak a secret:
    the browser sends the request as soon as the answer is rendered.
    """
    removed: list[str] = []

    def _link(match: re.Match) -> str:
        url = match.group(3)
        if _host_allowed(url):
            return match.group(0)
        removed.append(url)
        return f"{match.group(2)} [link removed]"

    text = MD_LINK.sub(_link, text)

    def _bare(match: re.Match) -> str:
        if _host_allowed(match.group(0)):
            return match.group(0)
        removed.append(match.group(0))
        return "[link removed]"

    text = BARE_URL.sub(_bare, text)
    return text, removed
# --- end lecture 29 ---
